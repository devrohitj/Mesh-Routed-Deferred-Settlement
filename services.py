import hmac
import logging
import threading
import time
import uuid
from datetime import UTC, datetime
from decimal import Decimal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import config, crypto
from .models import Account, MeshPacket, PaymentInstruction, Session, Transaction, db_lock

log = logging.getLogger(__name__)


def now_millis() -> int:
    return time.time_ns() // 1_000_000


DEMO_PIN = "1234"  # every seeded account uses this


class NotAuthorised(Exception):
    """The message is the reason returned to the caller."""


# Private keys of the simulated phones. A real phone keeps its own and never shares it.
demo_phone_keys: dict[str, Ed25519PrivateKey] = {}


class IdempotencyService:
    """In-memory stand-in for Redis SET NX EX."""

    def __init__(self):
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def claim(self, packet_hash: str) -> bool:
        """True only for the first caller. The lock makes check-and-set atomic."""
        with self._lock:
            if packet_hash in self._seen:
                return False
            self._seen[packet_hash] = time.time()
            return True

    def size(self) -> int:
        return len(self._seen)

    def evict_expired(self):
        cutoff = time.time() - config.IDEMPOTENCY_TTL_SECONDS
        with self._lock:
            for key in [k for k, t in self._seen.items() if t < cutoff]:
                del self._seen[key]

    def clear(self):
        with self._lock:
            self._seen.clear()


def settle(instruction: PaymentInstruction, packet_hash: str,
           bridge_node_id: str, hop_count: int) -> Transaction:
    """Debit, credit and ledger row in one database transaction."""
    with db_lock, Session.begin() as db:
        sender = db.get(Account, instruction.senderVpa)
        if sender is None:
            raise ValueError(f"Unknown sender VPA: {instruction.senderVpa}")
        receiver = db.get(Account, instruction.receiverVpa)
        if receiver is None:
            raise ValueError(f"Unknown receiver VPA: {instruction.receiverVpa}")

        if not crypto.signature_is_valid(instruction, sender.device_public_key):
            raise NotAuthorised("bad_signature")
        if not hmac.compare_digest(sender.pin_hash.encode(), instruction.pinHash.encode()):
            raise NotAuthorised("wrong_pin")

        amount = instruction.amount
        if amount <= 0:
            raise ValueError("Amount must be positive")

        if sender.balance < amount:
            log.warning("Insufficient balance: %s has ₹%s, tried to send ₹%s",
                        sender.vpa, sender.balance, amount)
            status = "REJECTED"
        else:
            sender.balance -= amount
            receiver.balance += amount
            status = "SETTLED"

        tx = Transaction(
            packet_hash=packet_hash,
            sender_vpa=instruction.senderVpa,
            receiver_vpa=instruction.receiverVpa,
            amount=amount,
            signed_at=datetime.fromtimestamp(instruction.signedAt / 1000, UTC),
            settled_at=datetime.now(UTC),
            bridge_node_id=bridge_node_id,
            hop_count=hop_count,
            status=status,
        )
        db.add(tx)
        db.flush()
        log.info("%s ₹%s from %s to %s (packetHash=%s..., bridge=%s, hops=%d)", status, amount,
                 sender.vpa, receiver.vpa, packet_hash[:12], bridge_node_id, hop_count)
    return tx


def _result(outcome, packet_hash, reason=None, transaction_id=None) -> dict:
    return {"outcome": outcome, "packetHash": packet_hash,
            "reason": reason, "transactionId": transaction_id}


class BridgeIngestionService:
    """hash -> claim -> decrypt -> freshness -> settle"""

    def __init__(self, idempotency: IdempotencyService):
        self.idempotency = idempotency

    def ingest(self, packet: MeshPacket, bridge_node_id: str, hop_count: int) -> dict:
        try:
            packet_hash = crypto.sha256_hex(packet.ciphertext)

            if not self.idempotency.claim(packet_hash):
                log.info("DUPLICATE packet %s... from bridge %s — dropped",
                         packet_hash[:12], bridge_node_id)
                return _result("DUPLICATE_DROPPED", packet_hash)

            try:
                instruction = crypto.decrypt(packet.ciphertext)
            except Exception as e:
                log.warning("Decryption failed for packet %s...: %s", packet_hash[:12], e)
                return _result("INVALID", packet_hash, "decryption_failed")

            # int() truncates toward zero, like Java long division
            age_seconds = int((now_millis() - instruction.signedAt) / 1000)
            if age_seconds > config.PACKET_MAX_AGE_SECONDS:
                return _result("INVALID", packet_hash, "stale_packet")
            if age_seconds < -300:  # clock-skew tolerance
                return _result("INVALID", packet_hash, "future_dated")

            try:
                tx = settle(instruction, packet_hash, bridge_node_id, hop_count)
            except NotAuthorised as e:
                return _result("INVALID", packet_hash, str(e))
            reason = "insufficient_balance" if tx.status == "REJECTED" else None
            return _result(tx.status, packet_hash, reason, tx.id)
        except Exception as e:
            log.exception("Ingestion error")
            return _result("INVALID", "?", f"internal_error: {e}")


def seed_accounts():
    with db_lock, Session.begin() as db:
        if db.query(Account).count() > 0:
            return
        for vpa, name, balance in (
            ("alice@demo", "Alice", "5000.00"),
            ("bob@demo", "Bob", "1000.00"),
            ("carol@demo", "Carol", "2500.00"),
            ("dave@demo", "Dave", "500.00"),
        ):
            key = demo_phone_keys[vpa] = Ed25519PrivateKey.generate()
            db.add(Account(vpa=vpa, holder_name=name, balance=Decimal(balance),
                           pin_hash=crypto.sha256_hex(DEMO_PIN),
                           device_public_key=key.public_key().public_bytes_raw()))
        log.info("Seeded 4 demo accounts")


def create_packet(sender_vpa: str, receiver_vpa: str, amount: Decimal,
                  pin: str, ttl: int) -> MeshPacket:
    """Simulates the sender's phone."""
    instruction = PaymentInstruction(
        senderVpa=sender_vpa, receiverVpa=receiver_vpa, amount=amount,
        pinHash=crypto.sha256_hex(pin), nonce=str(uuid.uuid4()), signedAt=now_millis(),
    )
    if sender_vpa in demo_phone_keys:
        instruction.signature = crypto.sign(instruction, demo_phone_keys[sender_vpa])
    return MeshPacket(
        packetId=str(uuid.uuid4()), ttl=ttl, createdAt=now_millis(),
        ciphertext=crypto.encrypt(instruction, crypto.server_key.public_key),
    )


idempotency = IdempotencyService()
bridge = BridgeIngestionService(idempotency)
seed_accounts()
