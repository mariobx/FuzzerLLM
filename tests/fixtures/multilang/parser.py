def parse_packet(raw: bytes) -> dict[str, int]:
    """Parse a tiny binary packet header."""
    if len(raw) < 2:
        raise ValueError("too short")
    version = raw[0]
    length = raw[1]
    if length > len(raw) - 2:
        raise ValueError("truncated")
    return {"version": version, "length": length}


class Reader:
    def get_x(self) -> int:
        return self.x
