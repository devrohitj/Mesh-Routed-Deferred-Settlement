import threading
from decimal import ROUND_HALF_UP, Decimal

from pydantic import BaseModel, ConfigDict
from sqlalchemy import DateTime, Integer, LargeBinary, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool
from sqlalchemy.types import TypeDecorator

from . import config


class Money(TypeDecorator):
    """DECIMAL(19,2). Stored as integer paise because SQLite has no exact decimal type."""
    impl = Integer
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else int((value * 100).quantize(Decimal(1), ROUND_HALF_UP))

    def process_result_value(self, value, dialect):
        return None if value is None else Decimal(value).scaleb(-2)


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"

    vpa: Mapped[str] = mapped_column(String, primary_key=True)
    holder_name: Mapped[str] = mapped_column(String)
    balance: Mapped[Decimal] = mapped_column(Money)
    pin_hash: Mapped[str] = mapped_column(String(64))
    device_public_key: Mapped[bytes] = mapped_column(LargeBinary)
    version: Mapped[int] = mapped_column(Integer)

    # Optimistic locking, like JPA @Version
    __mapper_args__ = {
        "version_id_col": version,
        "version_id_generator": lambda v: 0 if v is None else v + 1,
    }


class Transaction(Base):
    __tablename__ = "transactions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    packet_hash: Mapped[str] = mapped_column(String(64), unique=True)
    sender_vpa: Mapped[str] = mapped_column(String)
    receiver_vpa: Mapped[str] = mapped_column(String)
    amount: Mapped[Decimal] = mapped_column(Money)
    signed_at = mapped_column(DateTime, nullable=False)
    settled_at = mapped_column(DateTime, nullable=False)
    bridge_node_id: Mapped[str] = mapped_column(String)
    hop_count: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String)  # SETTLED or REJECTED


class MeshPacket(BaseModel):
    """Over-the-wire format. Outer fields are readable, ciphertext is opaque."""
    packetId: str | None = None
    ttl: int = 0
    createdAt: int | None = None
    ciphertext: str | None = None


class PaymentInstruction(BaseModel):
    """Decrypted payload. Unknown fields are an error, as with Jackson's default."""
    model_config = ConfigDict(extra="forbid")

    senderVpa: str
    receiverVpa: str
    amount: Decimal
    pinHash: str
    nonce: str
    signedAt: int
    signature: str = ""  # Ed25519, by the sender's phone

    def signed_bytes(self) -> bytes:
        return self.model_dump_json(exclude={"signature"}).encode()


engine = create_engine(config.DATABASE_URL, connect_args={"check_same_thread": False},
                       poolclass=StaticPool)
Session = sessionmaker(engine, expire_on_commit=False)
# The in-memory database has one shared connection, so only one thread may use it at a time.
db_lock = threading.RLock()
Base.metadata.create_all(engine)
