"""Same values as application.properties, plus HOST and bridge tokens."""
import os

PORT = 8080
HOST = os.getenv("HOST", "127.0.0.1")
DATABASE_URL = "sqlite://"  # in-memory, recreated on every start
IDEMPOTENCY_TTL_SECONDS = 86400
PACKET_MAX_AGE_SECONDS = 86400
EVICTION_INTERVAL_SECONDS = 60


def bridge_tokens() -> dict[str, str]:
    """BRIDGE_TOKENS="node-1:secret1,node-2:secret2". If unset, every upload is refused."""
    pairs = (item.split(":", 1) for item in os.getenv("BRIDGE_TOKENS", "").split(",") if ":" in item)
    return {node.strip(): token.strip() for node, token in pairs}
