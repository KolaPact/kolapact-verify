"""Checks on a records officer's exported entry: who sent the job, which machine served it, what
it delivered and what KolaPact recorded as paid. Each check is named as the KolaPact devices name it,
and they run in the same order."""

import hashlib
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import canonical

PROTOCOL = "platform/1"

SEAT = "seat"
ORDER_SIGNATURE = "order-signature"
NODE = "node"
DELIVERY_SIGNATURE = "delivery-signature"
DELIVERY_MATCHES_ORDER = "delivery-matches-order"
RECEIPT_SIGNATURE = "receipt-signature"
RECEIPT_MATCHES = "receipt-matches"
COPY_DIGEST = "copy-digest"

CHECKS = [SEAT, ORDER_SIGNATURE, NODE, DELIVERY_SIGNATURE, DELIVERY_MATCHES_ORDER, RECEIPT_SIGNATURE, RECEIPT_MATCHES]


def message(purpose: str, body) -> bytes:
    """What every signature covers: the canonical JSON of the protocol, the purpose and the record,
    so a signature made for one purpose can't pass as another."""
    return canonical.dumps([PROTOCOL, purpose, body])


def verify(key_hex: str, purpose: str, signed) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex))
        key.verify(bytes.fromhex(signed["sig"]), message(purpose, signed["body"]))
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return False


def node_id(signing_key_hex: str) -> str:
    """A node is named after its signing key: the first 16 bytes of its SHA-256."""
    return hashlib.sha256(bytes.fromhex(signing_key_hex)).hexdigest()[:32]


@dataclass
class Result:
    order: str
    failed: str | None = None
    copy: str | None = None
    notes: list = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.failed is None and self.copy != "differs"


def check_entry(entry, admin_keys, platform_key) -> str | None:
    """The first check the entry fails, or None when all pass."""
    try:
        seat, order, node = entry["seat"]["body"], entry["order"]["body"], entry["node"]["body"]
        delivery, receipt = entry["delivery"]["body"], entry["receipt"]["body"]
    except (KeyError, TypeError):
        return SEAT

    if (
        not any(verify(key, "seat", entry["seat"]) for key in admin_keys)
        or seat.get("org") != order.get("org")
        or seat.get("member") != order.get("customer")
        or seat.get("records") != order.get("compliance")
    ):
        return SEAT
    if not verify(order.get("customer", ""), "order", entry["order"]):
        return ORDER_SIGNATURE
    signing = node.get("signing", "")
    if (
        not verify(signing, "registration", entry["node"])
        or _safe_node_id(signing) != node.get("node")
        or node.get("node") != order.get("node")
        or node.get("measurement") != order.get("measurement")
    ):
        return NODE
    if not verify(signing, "delivery", entry["delivery"]):
        return DELIVERY_SIGNATURE
    if (
        delivery.get("order") != order.get("id")
        or delivery.get("request") != order.get("request")
        or delivery.get("node") != order.get("node")
        or delivery.get("measurement") != order.get("measurement")
        or delivery.get("records") is None
    ):
        return DELIVERY_MATCHES_ORDER
    if not verify(platform_key, "receipt", entry["receipt"]):
        return RECEIPT_SIGNATURE
    if (
        receipt.get("order") != delivery.get("order")
        or receipt.get("request") != delivery.get("request")
        or receipt.get("answer") != delivery.get("answer")
        or receipt.get("node") != delivery.get("node")
        or receipt.get("records") != delivery.get("records")
        or receipt.get("credits") != order.get("price")
    ):
        return RECEIPT_MATCHES
    return None


def check_copy(entry, copy_bytes: bytes) -> str:
    """Whether the exported copy is the one the receipt names. A copy sealed again to a new records
    key differs by design, and only the records officer's own device can tell those apart."""
    digest = hashlib.sha256(copy_bytes).hexdigest()
    return "matches" if digest == entry["receipt"]["body"].get("records") else "differs"


def _safe_node_id(signing: str) -> str | None:
    try:
        return node_id(signing)
    except ValueError:
        return None
