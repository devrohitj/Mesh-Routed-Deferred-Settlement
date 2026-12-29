import threading
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

import pytest

from upimesh import crypto
from upimesh.models import Account, PaymentInstruction, Session
from upimesh.services import bridge, create_packet, idempotency, now_millis


@pytest.fixture(autouse=True)
def clear_cache():
    idempotency.clear()


def balance(vpa):
    with Session() as db:
        return db.get(Account, vpa).balance


def test_single_packet_delivered_by_three_bridges_settles_exactly_once():
    alice, bob = balance("alice@demo"), balance("bob@demo")
    packet = create_packet("alice@demo", "bob@demo", Decimal("100.00"), "1234", 5)
    start = threading.Barrier(3)

    def deliver(i):
        start.wait()
        return bridge.ingest(packet, f"bridge-{i}", 3)["outcome"]

    with ThreadPoolExecutor(3) as pool:
        outcomes = list(pool.map(deliver, range(3), timeout=5))

    assert outcomes.count("SETTLED") == 1
    assert outcomes.count("DUPLICATE_DROPPED") == 2
    assert balance("alice@demo") == alice - 100
    assert balance("bob@demo") == bob + 100


def test_tampered_ciphertext_is_rejected():
    packet = create_packet("alice@demo", "bob@demo", Decimal("50.00"), "1234", 5)
    chars = list(packet.ciphertext)
    mid = len(chars) // 2
    chars[mid] = "B" if chars[mid] == "A" else "A"
    packet.ciphertext = "".join(chars)

    assert bridge.ingest(packet, "bridge-x", 1)["outcome"] == "INVALID"


def test_encrypt_decrypt_round_trip():
    original = PaymentInstruction(senderVpa="alice@demo", receiverVpa="bob@demo",
                                  amount=Decimal("123.45"), pinHash="abcdef",
                                  nonce="nonce-1", signedAt=now_millis())
    assert crypto.decrypt(crypto.encrypt(original, crypto.server_key.public_key)) == original


def test_insufficient_balance_is_reported_as_rejected():
    before = balance("dave@demo")
    packet = create_packet("dave@demo", "bob@demo", Decimal("9999.00"), "1234", 5)

    result = bridge.ingest(packet, "bridge-x", 1)

    assert (result["outcome"], result["reason"]) == ("REJECTED", "insufficient_balance")
    assert balance("dave@demo") == before


def test_wrong_pin_moves_no_money():
    before = balance("alice@demo")
    packet = create_packet("alice@demo", "bob@demo", Decimal("10.00"), "0000", 5)

    result = bridge.ingest(packet, "bridge-x", 1)

    assert (result["outcome"], result["reason"]) == ("INVALID", "wrong_pin")
    assert balance("alice@demo") == before
