**English** | [简体中文](README_ZH.md)

# MicroTech Device Link Contract

This repository is the canonical source for the `device-link/v1` BLE contract.
`protocol.yaml` is normative. `vectors/golden.json` contains byte-level examples
and bounded operation-lifecycle scenarios; both files contribute to the
normalized contract digest. Validate with
`pip install -r requirements.txt && python3 tooling/check.py`; the parent
repository runs the same checker via
`python3 tests/run_python_tests.py contracts`.

This profile defines BLE transport, Wi-Fi provisioning and weather location sharing.

## Optional data profiles

The control profile retains its own version and digest. [Stream v1](stream/protocol.yaml)
adds a separate authenticated GATT service for CoC discovery and receive progress.
Each channel selects one purpose and returns a persistent binding ID and a channel ID.
The phone reports reads every 64 KiB so the device can bound unconsumed data to 128 KiB.
[File v1](file/protocol.yaml) uses one
transaction per channel with byte counts, SHA-256 and durable checkpoints.
[Network v1](network/protocol.yaml) multiplexes TCP streams to public DNS names on
port 443. The phone resolves each name and opens the socket. The device terminates
TLS and validates the server. [Network vectors](network/vectors/golden.json)
cover the authenticated control characteristic and framed streams.
The [Stream vectors](stream/vectors/golden.json) and [File vectors](file/vectors/golden.json)
include invalid input. Validate each profile from this directory.

```sh
python3 tooling/check.py --profile control
python3 tooling/check.py --profile stream
python3 tooling/check.py --profile file
python3 tooling/check.py --profile network
python3 -m unittest discover -s tests
```

## GATT and discovery

The profile uses one service and two authenticated encrypted characteristics:

| Characteristic | Property | Maximum ATT value |
| --- | --- | ---: |
| `command_rx` | Write Request | 495 bytes |
| `server_tx` | Indicate | 495 bytes |

Clients discover the service by its complete 128-bit UUID in advertising data
(AD type `0x07`). The local name is informational. The contract fixes each UUID
in canonical text form and in complete little-endian ATT octet order. A client
enables `server_tx` indications by writing `02 00` to its encrypted and
authenticated CCCD before sending a command.

GATT rejections use the NimBLE SC-only security gate before application access
callbacks. A server MUST reject a link that is not both encrypted and
authenticated with insufficient authentication `0x05`. `0x0f` remains the
standard insufficient encryption value; clients SHOULD treat both `0x05` and
`0x0f` as a request to complete secure pairing or re-encryption. Invalid
attribute value length is `0x0d`, invalid header value is `0x13`, indications
not enabled is the profile value `0xfd`, and an unconfirmed prior `server_tx`
indication is the profile value `0xfe`.

## Security

Pairing uses LE Secure Connections Numeric Comparison with MITM protection and
a 16-byte encryption key. The device exposes DisplayYesNo capability and accepts
an unbonded peer only while a locally opened physical-confirmation window is
active. This is the authenticated Numeric Comparison association model defined
by the [Bluetooth Core Security Manager specification][bluetooth-sm].

The device retains one persistent bond. That peer may reconnect outside the
pairing window. Replacing it requires a locally confirmed clear of the old bond,
followed by a new physical-confirmation pairing window. Remote, lossless bond
replacement is not a v1 guarantee: after the local clear, pairing or storage
failure does not restore the old bond. OOB bootstrap and application encryption
are not part of this profile.

## MTU and capacity

The preferred and required ATT MTU is 498. A Write or Indication PDU uses three
bytes before the attribute value, leaving `498 - 3 = 495` bytes for one Device
Link message. Device Link does not add application fragmentation.

An implementation may use L2CAP and Link Layer Data Length Extension (DLE) to
carry the ATT PDU. Their header and fragmentation arithmetic is an ESP-IDF
implementation detail, not a cross-host v1 conformance condition.

MTU 498 is a v1 capability baseline that reserves one complete 495-byte ATT
Value, and therefore one 495-byte application message, for future commands and
events. It is intentionally not
derived from the largest message currently defined. Existing fixed-binary
messages still require a new opcode or protocol version when their layouts
change.

`GET_INFO` is the only command admitted below MTU 498. Every other known
command returns an empty `MTU_TOO_SMALL` response, so recovery first negotiates
MTU 498 before `GET_OPERATION`, `GET_STATUS`, or `ACK_OPERATION`. An ATT Value
that exceeds 495 bytes is rejected by ATT length validation before application
MTU routing. The 495/496-byte vectors validate the ATT Value boundary; they are
not application messages.

For an otherwise valid request, unknown or reserved opcodes are resolved before
the full-MTU check. Known commands then apply the MTU check, payload validation,
operation-slot admission, and observable command preconditions in that order.

## Messages

All integers are little endian. Messages use these headers:

```text
request   [opcode:u8, request_id:u8, payload...]
response  [opcode|0x80:u8, request_id:u8, status:u8, payload...]
unknown   [0x80:u8, request_id:u8, UNSUPPORTED:u8, offending_opcode:u8]
event     [0xf0:u8, event_id:u8, payload...]
```

Request IDs 1..255 are scoped to one BLE connection and correlate a command
with its immediate response. Opcodes `0x00` and `0x70` are reserved. An unknown
or reserved opcode with a valid header uses the fixed four-byte `unknown`
response; this avoids the `0x70 | 0x80 == 0xf0` event-marker collision. An
opcode with bit 7 set, request ID zero, or a truncated header is rejected with
ATT `0x13` instead. Ordinary non-success command responses have no payload.

| Opcode | Command | Successful result |
| ---: | --- | --- |
| 1 | `GET_INFO` | Link, product-compatibility firmware triple, pairing-window, and required-MTU fields |
| 2 | `GET_STATUS` | Current Wi-Fi snapshot |
| 3 | `SCAN` | `operation_id` |
| 4 | `SET_CREDENTIALS` | `operation_id` |
| 5 | `CONNECT` | `operation_id` |
| 6 | `DISCONNECT` | `operation_id` |
| 7 | `FORGET` | `operation_id` |
| 8 | `GET_OPERATION` | The current active or retained terminal record |
| 9 | `ACK_OPERATION` | Clears the matching retained terminal record |
| 10 | `SET_WEATHER_LOCATION` | Persists the weather coordinates |
| 11 | `CLEAR_WEATHER_LOCATION` | Clears the weather coordinates |

Accepted asynchronous commands return `operation_id`. The matching terminal
event is sent at most once and is omitted if the client ACKs first or if the
ACCEPTED indication was discarded on disconnect.

Weather commands are synchronous and independent of the Wi-Fi operation slot.
SET carries WGS84 latitude then longitude as signed little-endian `i16` values
in hundredths of a degree, within ±9000 and ±18000 respectively. Zero is valid.
CLEAR takes no payload and is idempotent. Coordinates persist until updated,
cleared, unpaired or factory reset. Both responses have empty payloads.
`OK` confirms durable storage. Weather refresh runs asynchronously.
`UNAVAILABLE` indicates service unavailability and `STORAGE` a persistence failure.

The events are:

- `WIFI_STATUS [state, failure, profile_ssid]`
- `SCAN_COMPLETE [operation_id, failure, count, networks...]`
- `OPERATION_COMPLETE [operation_id, operation, failure]`

SSID and profile fields are strict UTF-8 without Unicode control characters.
OPEN credentials require an empty password. PERSONAL passwords contain 8..63
printable ASCII bytes. Scan results carry at most five records; empty SSIDs and
hidden SSIDs, invalid UTF-8, control characters, and SSIDs longer than 32 bytes
are filtered before encoding. Source records that are not `OPEN` or `PERSONAL`
are filtered. Remaining records are coalesced by `(SSID, security)`, keeping the
strongest RSSI (`>` replaces; equal RSSI keeps the earlier record). The wire has
no BSSID, so those keys are the only client-visible identity. `count` is the
number of retained wire records after filtering, coalescing, and the five-record
limit; ordering among distinct keys is not part of this contract. RSSI is an
`i8` in the inclusive range -127..127.

`GET_INFO` `firmware_major/minor/patch` is a product compatibility triple, not a
git identity or build fingerprint.

`SET_CREDENTIALS` validates only the wire profile. If the actual AP security
class does not match the selected profile, `CONNECT` is accepted and completes
with `AUTHENTICATION`.

`profile_ssid` identifies the saved profile, so it can temporarily differ from
the SSID of an existing link after `SET_CREDENTIALS` succeeds while connected.

The observable success postconditions are fixed against the complete
`WIFI_STATUS(state, failure, profile_ssid)` snapshot:

| Operation | State | Failure | Profile |
| --- | --- | --- | --- |
| `SCAN` | unchanged | unchanged | unchanged |
| `SET_CREDENTIALS` | unchanged | unchanged | present |
| `CONNECT` | `CONNECTED` | `NONE` | present |
| `DISCONNECT` | `IDLE` | `NONE` | retained unchanged |
| `FORGET` | `IDLE` | `NONE` | absent |

Thus `SET_CREDENTIALS` does not initiate a connection or change an existing
link, while `CONNECTED` means IPv4 is available. `CONNECT` and `FORGET` return
immediate `NOT_FOUND` without creating an operation when no profile exists.
`DISCONNECT` while already disconnected is accepted and completes
successfully. An occupied operation slot therefore returns `BUSY` before a
missing-profile precondition is evaluated.

## Transactions and recovery

Only one `server_tx` indication may await confirmation. A command remains
pending until its response indication is confirmed, and a new Write is rejected
with ATT `0xfe` while any response or event indication remains unconfirmed.

Accepted asynchronous commands return a nonzero little-endian `operation_id`
(`u32`). Operation IDs are unique within one boot and are independent of the
connection-scoped request ID. The device has one operation slot. An active or
unacknowledged terminal record makes another asynchronous command return
`BUSY`; status and operation queries remain available.

Operation IDs never wrap or repeat within a boot. After the allocator is
exhausted, new asynchronous commands return an empty `INTERNAL` response until
reboot. While that boot continues, every accepted operation eventually reaches
`SUCCEEDED` or `FAILED` within an implementation-defined but finite timeout.
The timeout starts when the operation is accepted and occupies the operation
slot. A timeout produces the `TIMEOUT` failure and a terminal record; the
protocol does not set an internal retry algorithm or timeout duration.

`GET_OPERATION` returns the slot's operation, phase, failure and retained scan
results. A terminal event, if sent, must match that retained record in
operation ID, operation, failure, and (for `SCAN_COMPLETE`) count and complete
network list. With no record it returns `NOT_FOUND`.

`ACK_OPERATION` uses one rule on every connection: a matching terminal record
returns `OK`, an active record returns `BUSY`, and a missing or mismatched ID
returns `NOT_FOUND`. An outstanding indication still blocks the Write with ATT
`0xfe`. ACK does not require a prior `GET_STATUS`, a terminal indication, or a
recovery sequence. If the client ACKs after the record is terminal but before
the terminal event is sent, the device omits that event. A successful ACK does
not remove the record until the ACK response indication itself is confirmed, so
a disconnect before that confirmation leaves the record recoverable.

A BLE disconnect neither cancels the operation nor clears its record. Accepted
responses, `WIFI_STATUS` indications, and terminal events are never replayed.
If an accepted response was not confirmed, it is discarded and the operation
continues. Because an accepted response must be confirmed before its terminal
event, that event is also omitted on the new connection; the client reads
`GET_OPERATION`. After reconnecting, the bonded client should negotiate
MTU 498, then read `GET_OPERATION` and `GET_STATUS` and ACK a terminal
record if one exists.
That order is a client procedure; the device does not reject query or ACK
reordering beyond the ACK rule above. If `GET_OPERATION` is `ACTIVE`, the
client waits and queries again. A reboot clears the RAM record, after which
`GET_OPERATION` returns `NOT_FOUND` and only the current `GET_STATUS` snapshot
remains available.

An accepted response must be confirmed before its terminal event. `WIFI_STATUS`
updates are best-effort notifications: only the latest pending full snapshot is
retained, duplicate `(state, failure, profile_ssid)` snapshots are coalesced,
and pending ordinary updates may be discarded on disconnect. `GET_STATUS` is
authoritative and reflects the current snapshot immediately. `WIFI_STATUS` and
the terminal event are not ordered relative to each other. Ordinary
notifications may be sent after reconnect without waiting for ACK.

## Verification status

The schema, vectors, and checker are internally consistent. The profile remains
a freeze candidate. Its profile identity, UUIDs, characteristic properties,
security gates, frame markers, 498/495 transport boundaries, enum and status
values, operation set, and ATT error names and values are frozen for v1;
changing them requires a new profile/version. Numeric Comparison, local bond
clear and reconnect, ATT MTU 498, DLE, 495/496-byte boundaries, disconnect
query recovery, finite operation timeouts, and on-air interoperability have not
yet been validated on firmware and a mobile client.

[bluetooth-sm]: https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core_v6.3/out/en/host/security-manager-specification.html
