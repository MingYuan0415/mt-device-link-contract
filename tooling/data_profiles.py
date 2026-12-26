"""Independent byte-level examples for Device Link Stream and File v1."""

from hashlib import sha256
from struct import pack
from uuid import UUID


def _check(condition, message):
    if not condition:
        raise ValueError(message)


def _stream_examples(spec):
    for key in ("service", "info_characteristic", "consumed_characteristic"):
        UUID(spec[key])
    _check(spec["service"] == "8f2a8c20-65f6-4f44-9c04-9c4c2f7b6a31" and
           spec["info_characteristic"] == "8f2a8c21-65f6-4f44-9c04-9c4c2f7b6a31" and
           spec["consumed_characteristic"] == "8f2a8c22-65f6-4f44-9c04-9c4c2f7b6a31",
           "incompatible stream UUIDs")
    _check(spec["security"] == "bonded_authenticated_encrypted_le_sc_16_byte_key", "stream security")
    _check(spec["status"] == {"ok": 0, "unsupported": 1, "busy": 2, "denied": 3}, "invalid status")
    _check(spec["purpose"] == {"files": 1, "diagnostics": 2}, "invalid purpose")
    _check(spec["lifetime"]["handshake_timeout_ms"] == 20000 and
           spec["lifetime"]["inactivity_timeout_ms"] == 60000, "invalid stream timeout")
    _check(spec["info"] == ["version:u8", "psm:u16", "capabilities:u16"], "invalid Info layout")
    _check(spec["open"] == ["version:u8", "purpose:u8"], "invalid OPEN layout")
    _check(spec["response"] == ["status:u8", "version:u8", "binding_id:bytes16", "stream_id:u16"],
           "invalid handshake")
    downlink = spec["downlink"]
    _check(downlink["window_bytes"] == 131072 and downlink["step_bytes"] == 65536 and
           downlink["consumed"] == ["stream_id:u16", "consumed_bytes:u64"] and
           downlink["transport"] == "authenticated_gatt_write_request", "invalid downstream window")
    _check(spec["psm"] == {"min": 128, "max": 255}, "invalid dynamic PSM range")
    _check(spec["capabilities"] == {"files": 1, "diagnostics": 2}, "invalid capabilities")
    diagnostic = spec["diagnostics"]
    _check(diagnostic["modes"] == {"echo": 1, "upload": 2, "download": 3, "duplex": 4} and
           diagnostic["availability"] == "diagnostic_firmware_only" and
           diagnostic["max_length"] == 10 * 1024 * 1024, "invalid diagnostic profile")
    _check(diagnostic["request"] == ["mode:u8", "length:u32"] and diagnostic["trailer"] == [
        "status:u8", "received_sha256:bytes32", "free_internal:u32", "min_free_internal:u32",
    ], "invalid diagnostic layout")
    return {
        "info": pack("<BHH", 1, 239, 3),
        "open_files": pack("BB", 1, spec["purpose"]["files"]),
        "open_diagnostics": pack("BB", 1, spec["purpose"]["diagnostics"]),
        "accepted": pack("BB", spec["status"]["ok"], 1) + bytes(range(16)) + pack("<H", 0x1234),
        "unsupported": pack("BB", spec["status"]["unsupported"], 1) + bytes(18),
        "consumed": pack("<HQ", 0x1234, downlink["step_bytes"]),
        "diagnostic_duplex_10mib": pack("<BI", diagnostic["modes"]["duplex"], diagnostic["max_length"]),
    }


def _encoded_path(name):
    encoded = name.encode()
    return pack("<H", len(encoded)) + encoded


def _file_examples(spec):
    _check(spec["frame"] == ["length:u16", "opcode:u8", "payload:bytes"], "invalid frame")
    _check(spec["length"] == {"includes": "opcode_and_payload", "min": 1, "max": 4097}, "frame length")
    _check(spec["max_entries"] == 16 and spec["stream_purpose"] == 1, "file profile mismatch")
    _check(spec["checkpoint_bytes"] == 262144, "incompatible checkpoint interval")
    _check(spec["preparation"] == {"interval_ms": 15000, "checkpoint_offset": 0},
           "invalid preparation heartbeat")
    _check(spec["types"]["max_component_bytes"] == 255 and
           spec["types"]["max_relative_bytes"] == 1023, "unexpected filename limits")
    operations = "LIST STAT PUT GET READY DATA CHECKPOINT FINISH COMPLETE CANCEL ERROR".split()
    reasons = ("invalid unavailable busy stale not_found no_space io integrity denied "
               "too_large cancelled out_of_memory").split()
    _check(spec["opcodes"] == dict(zip(operations, range(1, 12))), "invalid opcodes")
    _check(spec["errors"] == dict(zip(reasons, range(1, 13))), "invalid error codes")
    _check(spec["types"]["cursor"] == ["generation:u32", "revision:u32", "offset:u64", "pass:u8"]
           and spec["types"]["pass"] == {"end_or_first": 0, "directories": 1, "files": 2},
           "invalid directory cursor")
    _check(spec["types"]["entry"] == ["kind:u8", "size:u64", "modified_epoch_seconds:u32", "name:path"]
           and spec["types"]["kind"] == {"file": 0, "directory": 1}, "invalid directory entry")
    _check(spec["messages"] == {
        "list_request": ["path:path", "cursor:cursor"],
        "list_response": ["next:cursor", "total:u64", "free:u64", "count:u8"],
        "stat_request": ["path:path"], "stat_response": ["entry:entry"],
        "put_request": ["source:transfer"], "get_request": ["source:transfer"],
        "ready": ["size:u64", "offset:u64", "digest:sha256", "prefix:sha256", "actual_path:path"],
        "data": ["content:bytes"], "checkpoint": ["offset:u64"], "finish": ["digest:sha256"],
        "complete": ["actual_path:path"], "cancel_request": ["id:id", "path:path"],
        "cancel_response": [], "error": ["reason:u8"],
    }, "invalid file message layouts")
    _check(spec["types"]["transfer"] == [
        "id:id", "path:path", "generation:u32", "revision:u32", "resume:u8",
        "size:u64", "digest:sha256", "offset:u64", "prefix:sha256",
    ], "invalid transfer identity")

    def frame(name, payload):
        return pack("<HB", len(payload) + 1, spec["opcodes"][name]) + payload

    digest = sha256(b"abc").digest()
    prefix = sha256(b"").digest()
    path = _encoded_path("A/测.txt")
    identity = bytes(range(16)) + path
    source = identity + pack("<IIBQ", 2, 5, 0, 3)
    return {
        "list_root": frame("LIST", bytes(19)),
        "list_response": frame("LIST", pack("<IIQBQQB", 2, 5, 0, 0, 1 << 33, (1 << 32) + 1, 1)),
        "stat_request": frame("STAT", path),
        "stat_response": frame("STAT", pack("<BQI", 0, 3, 1735689600) + _encoded_path("测.txt")),
        "put": frame("PUT", source + digest + bytes(8) + prefix),
        "get": frame("GET", source + bytes(40) + prefix),
        "ready": frame("READY", pack("<QQ", 3, 0) + digest + prefix + path),
        "data": frame("DATA", b"abc"),
        "checkpoint": frame("CHECKPOINT", pack("<Q", spec["checkpoint_bytes"])),
        "preparing": frame("CHECKPOINT", pack("<Q", spec["preparation"]["checkpoint_offset"])),
        "finish": frame("FINISH", digest),
        "complete": frame("COMPLETE", path),
        "cancel_request": frame("CANCEL", identity),
        "cancel_response": frame("CANCEL", b""),
        "error_stale": frame("ERROR", bytes([spec["errors"]["stale"]])),
    }


def validate(profile, spec, vectors):
    _check(profile in ("stream", "file"), "unknown data profile")
    _check(spec["profile"] == f"device-link-{profile}/v1", "profile mismatch")
    _check(spec["version"] == 1 and spec["byte_order"] == "little", "unsupported wire version")
    examples = _stream_examples(spec) if profile == "stream" else _file_examples(spec)
    negative = "invalid_info" if profile == "stream" else "invalid"
    _check(vectors.keys() == set(examples) | {negative}, "vector names differ")
    for key, value in examples.items():
        _check(vectors[key] == value.hex(), f"{key}: encoded value mismatch")
    _check(vectors[negative], "no negative examples")
    for hex_value in vectors[negative]:
        value = bytes.fromhex(hex_value)
        if profile == "stream":
            valid = len(value) == 5 and value[0] == 1 and 128 <= int.from_bytes(value[1:3], "little") <= 255
        else:
            valid = (3 <= len(value) <= 4099 and int.from_bytes(value[:2], "little") == len(value) - 2
                     and value[2] in spec["opcodes"].values())
            if valid and value[2] == spec["opcodes"]["DATA"]:
                valid = len(value) > 3
            if valid and value[2] == spec["opcodes"]["ERROR"]:
                valid = len(value) == 4 and value[3] in spec["errors"].values()
        _check(not valid, "valid frame in negative examples")
