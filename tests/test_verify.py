import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from unittest import mock

from kolapact_verify import canonical, cli, published, records


def keypair():
    private = Ed25519PrivateKey.generate()
    return private, private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def sign(private, purpose, body):
    return {"body": body, "sig": private.sign(records.message(purpose, body)).hex()}


class Parties:
    def __init__(self):
        self.admin, self.admin_key = keypair()
        self.member, self.member_key = keypair()
        self.node, self.node_key = keypair()
        self.platform, self.platform_key = keypair()

    def entry(self):
        records_key = "ab" * 32
        node = records.node_id(self.node_key)
        measurement = "11" * 32
        request, answer = "22" * 32, "33" * 32
        copy_bytes = canonical.dumps({"order": "o1", "sealed": "...."})
        copy_digest = hashlib.sha256(copy_bytes).hexdigest()
        seat = {"org": "harbour", "serial": "harbour-1", "member": self.member_key, "kind": "person",
                "label": "ana", "not_after": 1_900_000_000, "records": records_key}
        order = {"id": "0f" * 16, "customer": self.member_key, "org": "harbour", "node": node,
                 "measurement": measurement, "terms": "44" * 32, "unit": "question", "price": 60,
                 "expires": 1_800_000_000, "compliance": records_key, "request": request}
        registration = {"node": node, "build": "open-model-1", "measurement": measurement,
                        "exchange": "55" * 32, "signing": self.node_key,
                        "evidence": {"kind": "sample", "token": "sample"}}
        delivery = {"order": order["id"], "request": request, "answer": answer, "node": node,
                    "measurement": measurement, "records": copy_digest}
        receipt = {"order": order["id"], "request": request, "answer": answer, "node": node,
                   "credits": 60, "records": copy_digest}
        entry = {"seat": sign(self.admin, "seat", seat), "order": sign(self.member, "order", order),
                 "node": sign(self.node, "registration", registration),
                 "delivery": sign(self.node, "delivery", delivery),
                 "receipt": sign(self.platform, "receipt", receipt)}
        return entry, copy_bytes

    def check(self, entry):
        return records.check_entry(entry, [self.admin_key], self.platform_key)


class Canonical(unittest.TestCase):
    def test_sorted_compact_and_escaped(self):
        self.assertEqual(canonical.dumps({"b": 1, "a": [True, None, "x\n\"é"]}), '{"a":[true,null,"x\\n\\"é"],"b":1}'.encode())
        self.assertEqual(canonical.dumps("\x01\x7f"), b'"\\u0001\x7f"')

    def test_refuses_floats_large_integers_and_non_canonical_input(self):
        for bad in (1.5, 2**53, {"é": 1}):
            with self.assertRaises(canonical.NotCanonical):
                canonical.dumps(bad)
        with self.assertRaises(canonical.NotCanonical):
            canonical.loads(b'{"b":1, "a":2}')
        with self.assertRaises(canonical.NotCanonical):
            canonical.loads(b'{"a":1.0}')
        self.assertEqual(canonical.loads(b'{"a":2,"b":1}'), {"a": 2, "b": 1})


class Entries(unittest.TestCase):
    def setUp(self):
        self.p = Parties()
        self.entry, self.copy = self.p.entry()

    def test_a_genuine_entry_passes(self):
        self.assertIsNone(self.p.check(self.entry))
        self.assertEqual(records.check_copy(self.entry, self.copy), "matches")

    def test_each_tampering_fails_the_check_that_covers_it(self):
        cases = [
            (records.SEAT, lambda e: e["seat"]["body"].update(org="other")),
            (records.SEAT, lambda e: e["seat"]["body"].update(records=None)),
            (records.ORDER_SIGNATURE, lambda e: e["order"]["body"].update(price=1)),
            (records.NODE, lambda e: e["node"]["body"].update(build="another")),
            (records.DELIVERY_SIGNATURE, lambda e: e["delivery"]["body"].update(answer="66" * 32)),
            (records.RECEIPT_SIGNATURE, lambda e: e["receipt"]["body"].update(credits=1)),
        ]
        for expected, tamper in cases:
            entry = copy.deepcopy(self.entry)
            tamper(entry)
            self.assertEqual(self.p.check(entry), expected)

    def test_records_signed_by_the_wrong_party_or_for_the_wrong_purpose_fail(self):
        entry = copy.deepcopy(self.entry)
        entry["receipt"] = sign(self.p.node, "receipt", entry["receipt"]["body"])
        self.assertEqual(self.p.check(entry), records.RECEIPT_SIGNATURE)
        entry = copy.deepcopy(self.entry)
        entry["delivery"] = sign(self.p.node, "answer", entry["delivery"]["body"])
        self.assertEqual(self.p.check(entry), records.DELIVERY_SIGNATURE)

    def test_consistently_signed_records_that_disagree_fail(self):
        entry = copy.deepcopy(self.entry)
        body = dict(entry["receipt"]["body"], credits=59)
        entry["receipt"] = sign(self.p.platform, "receipt", body)
        self.assertEqual(self.p.check(entry), records.RECEIPT_MATCHES)
        entry = copy.deepcopy(self.entry)
        body = dict(entry["delivery"]["body"], request="77" * 32)
        entry["delivery"] = sign(self.p.node, "delivery", body)
        self.assertEqual(self.p.check(entry), records.DELIVERY_MATCHES_ORDER)

    def test_a_node_name_that_isnt_its_key_fails(self):
        entry = copy.deepcopy(self.entry)
        other, other_key = keypair()
        body = dict(entry["node"]["body"], signing=other_key)
        entry["node"] = sign(other, "registration", body)
        self.assertEqual(self.p.check(entry), records.NODE)

    def test_a_changed_copy_differs(self):
        self.assertEqual(records.check_copy(self.entry, self.copy + b" "), "differs")


class Command(unittest.TestCase):
    def test_entries_in_a_folder(self):
        p = Parties()
        with tempfile.TemporaryDirectory() as d:
            for name in ("a", "b"):
                entry, copy_bytes = p.entry()
                Path(d, f"{name}.entry.json").write_bytes(canonical.dumps(entry))
                Path(d, f"{name}.copy.json").write_bytes(copy_bytes)
            args = ["entries", d, "--platform-key", p.platform_key, "--admin-key", p.admin_key, "--offline"]
            self.assertEqual(cli.main(args), 0)
            Path(d, "b.copy.json").write_bytes(b'{"changed":true}')
            self.assertEqual(cli.main(args), 1)
            self.assertEqual(cli.main(args + ["--resealed"]), 0)
            Path(d, "c.entry.json").write_bytes(json.dumps(entry, indent=2).encode())
            self.assertEqual(cli.main(args + ["--resealed"]), 1, "an entry that isn't canonical fails")

    def test_the_exports_keys_file_and_the_published_platform_keys(self):
        p = Parties()
        with tempfile.TemporaryDirectory() as d:
            entry, copy_bytes = p.entry()
            Path(d, "a.entry.json").write_bytes(canonical.dumps(entry))
            keys = {"org": "harbour", "platform_key": p.platform_key, "admin_keys": [p.admin_key]}
            Path(d, "keys.json").write_bytes(canonical.dumps(keys))
            with mock.patch.object(published, "platform_keys", return_value=[p.platform_key]):
                self.assertEqual(cli.main(["entries", d]), 0, "keys.json is enough, and the key is published")
            with mock.patch.object(published, "platform_keys", return_value=["ab" * 32]):
                self.assertEqual(cli.main(["entries", d]), 1, "a key KolaPact doesn't publish fails")
                self.assertEqual(cli.main(["entries", d, "--offline"]), 0)
            with mock.patch.object(published, "platform_keys", side_effect=published.Unavailable("no network")):
                self.assertEqual(cli.main(["entries", d]), 0, "a comparison that couldn't be made fails nothing")
            Path(d, "keys.json").unlink()
            self.assertEqual(cli.main(["entries", d, "--offline"]), 2, "no keys at all")

    def test_one_record(self):
        p = Parties()
        entry, _ = p.entry()
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "receipt.json")
            path.write_bytes(canonical.dumps(entry["receipt"]))
            self.assertEqual(cli.main(["record", str(path), "--key", p.platform_key, "--purpose", "receipt"]), 0)
            self.assertEqual(cli.main(["record", str(path), "--key", p.platform_key, "--purpose", "delivery"]), 1)


if __name__ == "__main__":
    unittest.main()
