import unittest

from tooling.check import ROOT, load_protocol, load_vectors, normalized_digest
from tooling.data_profiles import validate


class DataProfileTest(unittest.TestCase):
    def load(self, profile):
        root = ROOT / profile
        return load_protocol(root / "protocol.yaml"), load_vectors(root / "vectors" / "golden.json")

    def test_valid_profiles_hash_their_own_vectors(self):
        for profile in ("stream", "file", "network"):
            spec, vectors = self.load(profile)
            validate(profile, spec, vectors)
            before = normalized_digest(spec, vectors)
            vectors["extra"] = "00"
            self.assertNotEqual(before, normalized_digest(spec, vectors))
            with self.assertRaises(ValueError):
                validate(profile, spec, vectors)

    def test_wire_drift_fails_validation(self):
        for profile, group, key, value in [
            ("stream", "status", "denied", 2),
            ("stream", "capabilities", "diagnostics", 4),
            ("stream", "lifetime", "inactivity_timeout_ms", 5000),
            ("stream", "downlink", "window_bytes", 0),
            ("stream", "downlink", "step_bytes", 131072),
            ("stream", "downlink", "consumed", ["stream_id:u16", "consumed_bytes:u32"]),
            ("file", "errors", "too_large", 9),
            ("file", "types", "cursor", ["offset:u32"]),
            ("file", "messages", "checkpoint", ["offset:u32"]),
            ("file", "preparation", "checkpoint_offset", 262144),
            ("file", "length", "max", 8192),
            ("network", "window", "initial_bytes", 65536),
            ("network", "messages", "WINDOW_UPDATE", ["consumed:u32"]),
            ("network", "control", "state_flags", {"available": 2, "metered": 1}),
        ]:
            with self.subTest(field=key):
                spec, vectors = self.load(profile)
                spec[group][key] = value
                with self.assertRaises(ValueError):
                    validate(profile, spec, vectors)

    def test_modified_vectors_and_valid_negative_examples_are_rejected(self):
        for profile, positive, negative in (("stream", "info", "invalid_info"),
                                            ("file", "data", "invalid"),
                                            ("network", "data", "invalid")):
            spec, vectors = self.load(profile)
            vectors[negative].append(vectors[positive])
            with self.assertRaises(ValueError):
                validate(profile, spec, vectors)
            vectors[negative].pop()
            vectors[positive] = "00"
            with self.assertRaises(ValueError):
                validate(profile, spec, vectors)
