"""Simulated Bluetooth mesh."""
import logging
import threading

from .models import MeshPacket

log = logging.getLogger(__name__)


class VirtualDevice:
    def __init__(self, device_id: str, has_internet: bool):
        self.device_id = device_id
        self.has_internet = has_internet
        self._packets: dict[str, MeshPacket] = {}

    def hold(self, packet: MeshPacket):
        self._packets.setdefault(packet.packetId, packet)

    def held_packets(self) -> list[MeshPacket]:
        return list(self._packets.values())

    def holds(self, packet_id: str) -> bool:
        return packet_id in self._packets

    def packet_count(self) -> int:
        return len(self._packets)

    def clear(self):
        self._packets.clear()


class MeshSimulator:
    def __init__(self):
        self._lock = threading.RLock()
        self.devices = {
            d.device_id: d for d in (
                VirtualDevice("phone-alice", False),
                VirtualDevice("phone-stranger1", False),
                VirtualDevice("phone-stranger2", False),
                VirtualDevice("phone-stranger3", False),
                VirtualDevice("phone-bridge", True),
            )
        }

    def inject(self, device_id: str, packet: MeshPacket):
        with self._lock:
            if device_id not in self.devices:
                raise ValueError(f"Unknown device: {device_id}")
            self.devices[device_id].hold(packet)
        log.info("Packet %s injected at %s (TTL=%d)", packet.packetId[:8], device_id, packet.ttl)

    def gossip_once(self) -> tuple[int, dict[str, int]]:
        """Every device shares with every other. TTL drops by one per hop."""
        with self._lock:
            transfers = 0
            devices = list(self.devices.values())
            # Snapshot first so a packet moves only one hop per round
            snapshot = {d.device_id: d.held_packets() for d in devices}
            for src in devices:
                for packet in snapshot[src.device_id]:
                    if packet.ttl <= 0:
                        continue
                    for dst in devices:
                        if dst is src or dst.holds(packet.packetId):
                            continue
                        dst.hold(packet.model_copy(update={"ttl": packet.ttl - 1}))
                        transfers += 1
            log.info("Gossip round complete: %d packet transfers", transfers)
            return transfers, {d.device_id: d.packet_count() for d in devices}

    def collect_bridge_uploads(self) -> list[tuple[str, MeshPacket]]:
        with self._lock:
            return [(d.device_id, p) for d in self.devices.values() if d.has_internet
                    for p in d.held_packets()]

    def reset(self):
        with self._lock:
            for device in self.devices.values():
                device.clear()
