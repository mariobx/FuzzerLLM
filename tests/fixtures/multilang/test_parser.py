from parser import parse_packet


def test_parse_packet() -> None:
    res = parse_packet(b"\x01\x00")
    assert res["version"] == 1
