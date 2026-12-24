"""Harder stateful binary-protocol & nested-record parser fixture (Python)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class FrameHeader:
    magic: bytes
    version: int
    flags: int
    length: int


@dataclass
class ProtocolSession:
    max_frame_bytes: int = 4096
    frames_seen: int = 0
    errors: list[str] = field(default_factory=list)

    def feed(self, raw: bytes) -> list[tuple[FrameHeader, bytes]]:
        """Decode one or more length-prefixed frames from raw bytes."""
        if not isinstance(raw, (bytes, bytearray)):
            raise TypeError("raw must be bytes-like")
        out: list[tuple[FrameHeader, bytes]] = []
        pos = 0
        while pos < len(raw):
            if len(raw) - pos < 6:
                raise ValueError("truncated frame header")
            magic = bytes(raw[pos : pos + 2])
            if magic != b"FZ":
                raise ValueError(f"bad magic: {magic!r}")
            version = raw[pos + 2]
            if version not in (1, 2):
                raise ValueError(f"unsupported version: {version}")
            flags = raw[pos + 3]
            length = (raw[pos + 4] << 8) | raw[pos + 5]
            if length > self.max_frame_bytes:
                raise ValueError(f"frame too large: {length}")
            pos += 6
            if pos + length > len(raw):
                raise ValueError("truncated frame payload")
            payload = bytes(raw[pos : pos + length])
            pos += length
            self.frames_seen += 1
            out.append((FrameHeader(magic=magic, version=version, flags=flags, length=length), payload))
        return out
