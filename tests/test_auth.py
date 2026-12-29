from decimal import Decimal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from upimesh import services
from upimesh.main import app

local = TestClient(app, client=("127.0.0.1", 5000))
remote = TestClient(app, client=("203.0.113.9", 5000))


def packet():
    return services.create_packet("carol@demo", "bob@demo", Decimal("10.00"), "1234", 5)


def test_payment_signed_by_another_phone_is_refused(monkeypatch):
    monkeypatch.setitem(services.demo_phone_keys, "carol@demo", Ed25519PrivateKey.generate())
    result = services.bridge.ingest(packet(), "bridge-x", 1)
    assert (result["outcome"], result["reason"]) == ("INVALID", "bad_signature")


def test_bridge_needs_its_token(monkeypatch):
    monkeypatch.setenv("BRIDGE_TOKENS", "node-1:s3cret")
    body = packet().model_dump()

    def post(token):
        return remote.post("/api/bridge/ingest", json=body,
                           headers={"X-Bridge-Node-Id": "node-1", "X-Bridge-Token": token})

    assert post("wrong").status_code == 401
    assert post("s3cret").json()["outcome"] == "SETTLED"


def test_simulator_is_local_only():
    assert local.get("/api/accounts").status_code == 200
    assert remote.get("/api/accounts").status_code == 403
    assert remote.post("/api/demo/send", json={}).status_code == 403
