"""REST API and dashboard. Run: python -m upimesh.main"""
import asyncio
import contextlib
import hmac
import logging
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from . import config, crypto
from .mesh import MeshSimulator
from .models import Account, MeshPacket, Session, Transaction, db_lock
from .services import bridge, create_packet, idempotency

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(threadName)s] %(levelname)-5s %(name)s - %(message)s")

mesh = MeshSimulator()


async def _evict_forever():
    while True:
        idempotency.evict_expired()
        await asyncio.sleep(config.EVICTION_INTERVAL_SECONDS)


@contextlib.asynccontextmanager
async def lifespan(app):
    task = asyncio.create_task(_evict_forever())
    yield
    task.cancel()


app = FastAPI(title="UPI Offline Mesh", lifespan=lifespan)


# Only these answer other machines. Everything else is the local simulator.
REMOTE_PATHS = {"/api/bridge/ingest", "/api/server-key"}


@app.middleware("http")
async def local_only(request: Request, call_next):
    host = request.client.host if request.client else None
    if request.url.path not in REMOTE_PATHS and host not in ("127.0.0.1", "::1"):
        return JSONResponse({"detail": "local access only"}, status_code=403)
    return await call_next(request)


class DemoSendRequest(BaseModel):
    senderVpa: str
    receiverVpa: str
    amount: Decimal
    pin: str
    ttl: int | None = None
    startDevice: str | None = None


@app.get("/")
def dashboard():
    return FileResponse(Path(__file__).parent / "templates" / "dashboard.html")


@app.get("/api/server-key")
def server_public_key():
    return {"publicKey": crypto.server_key.public_key_base64(),
            "algorithm": "RSA-2048 / OAEP-SHA256",
            "hybridScheme": "RSA-OAEP encrypts an AES-256-GCM session key"}


@app.post("/api/demo/send")
def demo_send(req: DemoSendRequest):
    packet = create_packet(req.senderVpa, req.receiverVpa, req.amount, req.pin,
                           5 if req.ttl is None else req.ttl)
    start = req.startDevice or "phone-alice"
    mesh.inject(start, packet)
    return {"packetId": packet.packetId, "ciphertextPreview": packet.ciphertext[:64] + "...",
            "ttl": packet.ttl, "injectedAt": start}


@app.get("/api/mesh/state")
def mesh_state():
    return {
        "devices": [{"deviceId": d.device_id, "hasInternet": d.has_internet,
                     "packetCount": d.packet_count(),
                     "packetIds": [p.packetId[:8] for p in d.held_packets()]}
                    for d in mesh.devices.values()],
        "idempotencyCacheSize": idempotency.size(),
    }


@app.post("/api/mesh/gossip")
def mesh_gossip():
    transfers, counts = mesh.gossip_once()
    return {"transfers": transfers, "deviceCounts": counts}


@app.post("/api/mesh/flush")
def mesh_flush():
    uploads = mesh.collect_bridge_uploads()

    def upload(item):
        node, packet = item
        r = bridge.ingest(packet, node, 5 - packet.ttl)
        return {"bridgeNode": node, "packetId": packet.packetId[:8], "outcome": r["outcome"],
                "reason": r["reason"] or "",
                "transactionId": -1 if r["transactionId"] is None else r["transactionId"]}

    with ThreadPoolExecutor() as pool:  # parallel, to exercise idempotency
        results = list(pool.map(upload, uploads))
    return {"uploadsAttempted": len(uploads), "results": results}


@app.post("/api/mesh/reset")
def mesh_reset():
    mesh.reset()
    idempotency.clear()
    return {"status": "mesh and idempotency cache cleared"}


@app.post("/api/bridge/ingest")
def bridge_ingest(packet: MeshPacket,
                  x_bridge_node_id: str = Header("unknown"),
                  x_bridge_token: str = Header(""),
                  x_hop_count: int = Header(0)):
    expected = config.bridge_tokens().get(x_bridge_node_id)
    if not expected or not hmac.compare_digest(expected.encode(), x_bridge_token.encode()):
        raise HTTPException(401, "unknown bridge or wrong token")
    return bridge.ingest(packet, x_bridge_node_id, x_hop_count)


@app.get("/api/accounts")
def list_accounts():
    with db_lock, Session() as db:
        return [{"vpa": a.vpa, "holderName": a.holder_name, "balance": float(a.balance),
                 "version": a.version} for a in db.query(Account).all()]


@app.get("/api/transactions")
def list_transactions():
    with db_lock, Session() as db:
        rows = db.query(Transaction).order_by(Transaction.id.desc()).limit(20).all()
        return [{"id": t.id, "packetHash": t.packet_hash, "senderVpa": t.sender_vpa,
                 "receiverVpa": t.receiver_vpa, "amount": float(t.amount),
                 "signedAt": t.signed_at.isoformat() + "Z",
                 "settledAt": t.settled_at.isoformat() + "Z",
                 "bridgeNodeId": t.bridge_node_id, "hopCount": t.hop_count,
                 "status": t.status} for t in rows]


if __name__ == "__main__":
    uvicorn.run(app, host=config.HOST, port=config.PORT, proxy_headers=False)
