"""Structure-aware custom mutator bank for the fuzzer-llm project.

This module emits compile-ready C ``LLVMFuzzerCustomMutator`` implementations
and Python Atheris custom mutators that preserve format-specific framing,
length prefixes, and checksums across mutations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

FormatKind = Literal["json", "tlv_binary", "http_request", "sql_like", "xml_html", "line_protocol"]


@dataclass
class CustomMutatorArtifact:
    """A single generated custom mutator artifact."""

    format_kind: FormatKind
    language: Literal["c", "python"]
    filename: str
    code: str
    description: str
    preserves: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the artifact to a plain dictionary."""
        return {
            "format_kind": self.format_kind,
            "language": self.language,
            "filename": self.filename,
            "description": self.description,
            "preserves": list(self.preserves),
        }


def _crc32_c() -> str:
    """Return the tableless CRC32 implementation used by the C mutators."""
    return (
        "static uint32_t crc32_update(uint32_t crc, const uint8_t *buf, size_t len) {\n"
        "    for (size_t i = 0; i < len; i++) {\n"
        "        crc ^= buf[i];\n"
        "        for (int j = 0; j < 8; j++) {\n"
        "            uint32_t mask = -(crc & 1u);\n"
        "            crc = (crc >> 1) ^ (0xEDB88320u & mask);\n"
        "        }\n"
        "    }\n"
        "    return crc;\n"
        "}\n"
    )


def _crc32_trailer_c(crc: int) -> str:
    """Return a C expression computing the expected CRC32 trailer value."""
    return f"(uint32_t)0x{crc & 0xFFFFFFFF:08x}"


def emit_c_custom_mutator(format_kind: FormatKind, *, magic_prefix: bytes = b"TLV1") -> CustomMutatorArtifact:
    """Emit a C ``LLVMFuzzerCustomMutator`` for the given format kind."""
    if not magic_prefix:
        raise ValueError("magic_prefix must be a non-empty bytes object")

    magic_len = len(magic_prefix)
    magic_c = ", ".join(f"0x{b:02x}" for b in magic_prefix)

    if format_kind == "tlv_binary":
        code = _emit_c_tlv_binary(magic_len, magic_c, _crc32_trailer_c(0x12345678))
        preserves = ["magic_prefix", "length_prefix", "crc32_trailer"]
        description = "TLV binary: preserves magic, length prefix, and CRC32 trailer."
        filename = "custom_mutator_tlv_binary.c"
    elif format_kind == "json":
        code = _emit_c_json()
        preserves = ["bracket_delimiters", "json_structure"]
        description = "JSON: preserves outer brackets and mutates inner tokens."
        filename = "custom_mutator_json.c"
    elif format_kind == "http_request":
        code = _emit_c_http_request()
        preserves = ["http_request_structure", "crlf_headers"]
        description = "HTTP request: preserves request line, headers, and body framing."
        filename = "custom_mutator_http_request.c"
    elif format_kind == "sql_like":
        code = _emit_c_sql_like()
        preserves = ["sql_framing", "semicolon_terminator"]
        description = "SQL-like: preserves SELECT ... FROM ...; framing."
        filename = "custom_mutator_sql_like.c"
    elif format_kind == "xml_html":
        code = _emit_c_xml_html()
        preserves = ["tag_framing", "balanced_delimiters"]
        description = "XML/HTML: preserves <tag>...</tag> framing."
        filename = "custom_mutator_xml_html.c"
    elif format_kind == "line_protocol":
        code = _emit_c_line_protocol()
        preserves = ["line_protocol_framing", "newline_terminator"]
        description = "Line protocol: preserves measurement,tag=val field=val framing."
        filename = "custom_mutator_line_protocol.c"
    else:  # pragma: no cover - guarded by the type alias
        raise ValueError(f"Unsupported format kind: {format_kind!r}")

    header = (
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <string.h>\n\n"
        "extern size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize);\n\n"
    )
    full_code = header + code
    return CustomMutatorArtifact(
        format_kind=format_kind,
        language="c",
        filename=filename,
        code=full_code,
        description=description,
        preserves=preserves,
    )


def _emit_c_tlv_binary(magic_len: int, magic_c: str, crc_expr: str) -> str:
    """Return the C code for the TLV binary custom mutator."""
    magic_array = magic_c
    return (
        f"{_crc32_c()}"
        "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {\n"
        "    (void)Seed;\n"
        "    size_t header_len = " + str(magic_len) + " + 2;\n"
        "    size_t min_total = header_len + 4;\n"
        "    if (MaxSize < min_total) {\n"
        "        return 0;\n"
        "    }\n"
        "    if (Size < min_total) {\n"
        "        Size = min_total;\n"
        "        for (size_t i = 0; i < min_total; i++) {\n"
        "            Data[i] = 0;\n"
        "        }\n"
        "    }\n"
        "    size_t max_payload = MaxSize - min_total;\n"
        "    if (max_payload > 4096) {\n"
        "        max_payload = 4096;\n"
        "    }\n"
        "    size_t cur_payload = (Size > header_len) ? (Size - header_len) : 0;\n"
        "    if (cur_payload > max_payload) {\n"
        "        cur_payload = max_payload;\n"
        "    }\n"
        "    size_t mutated = LLVMFuzzerMutate(Data + " + str(magic_len) + ", cur_payload, max_payload);\n"
        "    if (mutated > max_payload) {\n"
        "        mutated = max_payload;\n"
        "    }\n"
        "    static const uint8_t kMagic[] = { " + magic_array + " };\n"
        "    memcpy(Data, kMagic, " + str(magic_len) + ");\n"
        "    Data[" + str(magic_len) + "] = (uint8_t)((mutated >> 8) & 0xFF);\n"
        "    Data[" + str(magic_len + 1) + "] = (uint8_t)(mutated & 0xFF);\n"
        "    uint32_t crc = 0xFFFFFFFFu;\n"
        "    crc = crc32_update(crc, Data, " + str(magic_len) + ");\n"
        "    crc = crc32_update(crc, Data + " + str(magic_len) + ", 2);\n"
        "    crc = crc32_update(crc, Data + " + str(magic_len) + ", mutated);\n"
        "    crc ^= 0xFFFFFFFFu;\n"
        "    uint32_t crc_le = __builtin_bswap32(crc);\n"
        "    memcpy(Data + header_len + mutated, &crc_le, 4);\n"
        "    return header_len + mutated + 4;\n"
        "}\n"
    )


def _emit_c_json() -> str:
    """Return the C code for the JSON custom mutator."""
    return (
        "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {\n"
        "    (void)Seed;\n"
        "    if (Size < 2 || MaxSize < 2) {\n"
        "        return 0;\n"
        "    }\n"
        "    char open = Data[0];\n"
        "    char close = (open == '{') ? '}' : (open == '[') ? ']' : 0;\n"
        "    if (close == 0) {\n"
        "        return 0;\n"
        "    }\n"
        "    if (Size < 2 || Data[Size - 1] != close) {\n"
        "        return 0;\n"
        "    }\n"
        "    size_t new_max = MaxSize < 4096 ? MaxSize : 4096;\n"
        "    if (Size > 2) {\n"
        "        size_t inner = Size - 2;\n"
        "        size_t mutated = LLVMFuzzerMutate(Data + 1, inner, inner > new_max ? new_max : inner);\n"
        "        if (mutated > inner) {\n"
        "            mutated = inner;\n"
        "        }\n"
        "        size_t new_size = mutated + 2;\n"
        "        if (new_size > MaxSize) {\n"
        "            new_size = MaxSize;\n"
        "        }\n"
        "        memmove(Data + new_size, Data + Size - 1, 1);\n"
        "        Data[new_size - 1] = close;\n"
        "        return new_size;\n"
        "    }\n"
        "    return 2;\n"
        "}\n"
    )


def _emit_c_http_request() -> str:
    """Return the C code for the HTTP request custom mutator."""
    return (
        "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {\n"
        "    (void)Seed;\n"
        "    if (Size < 20 || MaxSize < 20) {\n"
        "        return 0;\n"
        "    }\n"
        "    const char *crlf = \"\\r\\n\";\n"
        "    size_t header_end = 0;\n"
        "    for (size_t i = 0; i + 1 < Size; i++) {\n"
        "        if (Data[i] == '\\r' && Data[i + 1] == '\\n') {\n"
        "            size_t j = i + 2;\n"
        "            while (j + 1 < Size && Data[j] == '\\r' && Data[j + 1] == '\\n') {\n"
        "                j += 2;\n"
        "            }\n"
        "            header_end = j;\n"
        "            break;\n"
        "        }\n"
        "    }\n"
        "    if (header_end == 0) {\n"
        "        return 0;\n"
        "    }\n"
        "    size_t body_start = header_end;\n"
        "    size_t body_len = Size > body_start ? Size - body_start : 0;\n"
        "    size_t new_max = MaxSize < 8192 ? MaxSize : 8192;\n"
        "    size_t body_max = body_len > new_max ? new_max : body_len;\n"
        "    size_t mutated = 0;\n"
        "    if (body_max > 0) {\n"
        "        mutated = LLVMFuzzerMutate(Data + body_start, body_len, body_max);\n"
        "    }\n"
        "    size_t new_size = body_start + mutated;\n"
        "    if (new_size > MaxSize) {\n"
        "        new_size = MaxSize;\n"
        "    }\n"
        "    if (new_size < body_start) {\n"
        "        return 0;\n"
        "    }\n"
        "    memmove(Data + new_size, Data + Size, Size - body_start);\n"
        "    return new_size;\n"
        "}\n"
    )


def _emit_c_sql_like() -> str:
    """Return the C code for the SQL-like custom mutator."""
    return (
        "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {\n"
        "    (void)Seed;\n"
        "    if (Size < 10 || MaxSize < 10) {\n"
        "        return 0;\n"
        "    }\n"
        "    size_t semi = Size;\n"
        "    for (size_t i = 0; i < Size; i++) {\n"
        "        if (Data[i] == ';') {\n"
        "            semi = i;\n"
        "            break;\n"
        "        }\n"
        "    }\n"
        "    if (semi == Size || semi < 5) {\n"
        "        return 0;\n"
        "    }\n"
        "    size_t new_max = MaxSize < 4096 ? MaxSize : 4096;\n"
        "    size_t body_max = (semi - 1) > new_max ? new_max : (semi - 1);\n"
        "    size_t mutated = LLVMFuzzerMutate(Data + 1, semi - 1, body_max);\n"
        "    size_t new_size = 1 + mutated;\n"
        "    if (new_size + 1 > MaxSize) {\n"
        "        new_size = MaxSize - 1;\n"
        "    }\n"
        "    if (new_size < 2) {\n"
        "        return 0;\n"
        "    }\n"
        "    Data[new_size] = ';';\n"
        "    return new_size + 1;\n"
        "}\n"
    )


def _emit_c_xml_html() -> str:
    """Return the C code for the XML/HTML custom mutator."""
    return (
        "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {\n"
        "    (void)Seed;\n"
        "    if (Size < 6 || MaxSize < 6) {\n"
        "        return 0;\n"
        "    }\n"
        "    if (Data[0] != '<' || Data[Size - 1] != '>') {\n"
        "        return 0;\n"
        "    }\n"
        "    size_t new_max = MaxSize < 4096 ? MaxSize : 4096;\n"
        "    size_t inner = Size - 2;\n"
        "    size_t body_max = inner > new_max ? new_max : inner;\n"
        "    size_t mutated = LLVMFuzzerMutate(Data + 1, inner, body_max);\n"
        "    size_t new_size = 2 + mutated;\n"
        "    if (new_size > MaxSize) {\n"
        "        new_size = MaxSize;\n"
        "    }\n"
        "    if (new_size < 2) {\n"
        "        return 0;\n"
        "    }\n"
        "    Data[new_size - 1] = '>';\n"
        "    return new_size;\n"
        "}\n"
    )


def _emit_c_line_protocol() -> str:
    """Return the C code for the line protocol custom mutator."""
    return (
        "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {\n"
        "    (void)Seed;\n"
        "    if (Size < 10 || MaxSize < 10) {\n"
        "        return 0;\n"
        "    }\n"
        "    size_t nl = Size;\n"
        "    for (size_t i = 0; i < Size; i++) {\n"
        "        if (Data[i] == '\\n') {\n"
        "            nl = i;\n"
        "            break;\n"
        "        }\n"
        "    }\n"
        "    if (nl == Size || nl < 5) {\n"
        "        return 0;\n"
        "    }\n"
        "    size_t new_max = MaxSize < 4096 ? MaxSize : 4096;\n"
        "    size_t body_max = (nl - 1) > new_max ? new_max : (nl - 1);\n"
        "    size_t mutated = LLVMFuzzerMutate(Data + 1, nl - 1, body_max);\n"
        "    size_t new_size = 1 + mutated;\n"
        "    if (new_size + 1 > MaxSize) {\n"
        "        new_size = MaxSize - 1;\n"
        "    }\n"
        "    if (new_size < 2) {\n"
        "        return 0;\n"
        "    }\n"
        "    Data[new_size] = '\\n';\n"
        "    return new_size + 1;\n"
        "}\n"
    )


def emit_python_custom_mutator(format_kind: FormatKind, *, magic_prefix: bytes = b"TLV1") -> CustomMutatorArtifact:
    """Emit a Python Atheris ``CustomMutator`` for the given format kind."""
    if not magic_prefix:
        raise ValueError("magic_prefix must be a non-empty bytes object")

    if format_kind == "tlv_binary":
        code = _emit_python_tlv_binary(magic_prefix)
        preserves = ["magic_prefix", "length_prefix", "crc32_trailer"]
        description = "TLV binary: preserves magic, length prefix, and CRC32 trailer."
        filename = "custom_mutator_tlv_binary.py"
    elif format_kind == "json":
        code = _emit_python_json()
        preserves = ["bracket_delimiters", "json_structure"]
        description = "JSON: preserves outer brackets and mutates inner tokens."
        filename = "custom_mutator_json.py"
    elif format_kind == "http_request":
        code = _emit_python_http_request()
        preserves = ["http_request_structure", "crlf_headers"]
        description = "HTTP request: preserves request line, headers, and body framing."
        filename = "custom_mutator_http_request.py"
    elif format_kind == "sql_like":
        code = _emit_python_sql_like()
        preserves = ["sql_framing", "semicolon_terminator"]
        description = "SQL-like: preserves SELECT ... FROM ...; framing."
        filename = "custom_mutator_sql_like.py"
    elif format_kind == "xml_html":
        code = _emit_python_xml_html()
        preserves = ["tag_framing", "balanced_delimiters"]
        description = "XML/HTML: preserves <tag>...</tag> framing."
        filename = "custom_mutator_xml_html.py"
    elif format_kind == "line_protocol":
        code = _emit_python_line_protocol()
        preserves = ["line_protocol_framing", "newline_terminator"]
        description = "Line protocol: preserves measurement, tag=val, field=val framing."
        filename = "custom_mutator_line_protocol.py"
    else:  # pragma: no cover - guarded by the type alias
        raise ValueError(f"Unsupported format kind: {format_kind!r}")

    return CustomMutatorArtifact(
        format_kind=format_kind,
        language="python",
        filename=filename,
        code=code,
        description=description,
        preserves=preserves,
    )


def _emit_python_tlv_binary(magic_prefix: bytes) -> str:
    """Return the Python code for the TLV binary custom mutator."""
    magic_repr = repr(magic_prefix)
    magic_len = len(magic_prefix)
    return (
        "import random\n"
        "import struct\n"
        "import zlib\n\n\n"
        "def CustomMutator(data: bytes, max_size: int, seed: int) -> bytes:\n"
        "    magic_prefix = "
        + magic_repr
        + "\n"
        "    magic_len = "
        + str(magic_len)
        + "\n"
        "    min_total = magic_len + 6\n"
        "    if max_size < min_total:\n"
        "        return data[:max_size]\n"
        "    if data.startswith(magic_prefix) and len(data) >= min_total:\n"
        "        plen = struct.unpack_from('>H', data, magic_len)[0]\n"
        "        payload = data[magic_len + 2 : magic_len + 2 + plen]\n"
        "    else:\n"
        "        payload = data\n"
        "    if len(payload) == 0:\n"
        "        payload = b'A'\n"
        "    max_payload = max(0, max_size - min_total)\n"
        "    new_payload = bytearray(payload)\n"
        "    rng = random.Random(seed)\n"
        "    if len(new_payload) == 0 and max_payload > 0:\n"
        "        new_payload.append(rng.getrandbits(8))\n"
        "    elif new_payload:\n"
        "        idx = rng.randrange(len(new_payload))\n"
        "        new_payload[idx] = rng.getrandbits(8)\n"
        "    if len(new_payload) > max_payload:\n"
        "        new_payload = new_payload[:max_payload]\n"
        "    header = magic_prefix + struct.pack('>H', len(new_payload))\n"
        "    crc = zlib.crc32(header + new_payload) & 0xFFFFFFFF\n"
        "    out = header + new_payload + struct.pack('>I', crc)\n"
        "    return bytes(out)\n"
    )


def _emit_python_json() -> str:
    """Return the Python code for the JSON custom mutator."""
    return (
        "import random\n"
        "import json\n\n\n"
        "def CustomMutator(data: bytes, max_size: int, seed: int) -> bytes:\n"
        "    try:\n"
        "        text = data.decode('utf-8')\n"
        "    except UnicodeDecodeError:\n"
        "        return data\n"
        "    text = text.strip()\n"
        "    if not text:\n"
        "        return data\n"
        "    open_char = text[0]\n"
        "    close_char = {'{': '}', '[': ']'}.get(open_char)\n"
        "    if close_char is None:\n"
        "        return data\n"
        "    try:\n"
        "        obj = json.loads(text)\n"
        "    except (json.JSONDecodeError, ValueError):\n"
        "        return data\n"
        "    rng = random.Random(seed)\n"
        "    if isinstance(obj, dict):\n"
        "        keys = list(obj.keys())\n"
        "        if keys:\n"
        "            key = rng.choice(keys)\n"
        "            obj[key] = 'm' + str(rng.getrandbits(32))\n"
        "    elif isinstance(obj, list):\n"
        "        if obj:\n"
        "            idx = rng.randrange(len(obj))\n"
        "            obj[idx] = rng.getrandbits(32)\n"
        "    elif isinstance(obj, bool):\n"
        "        obj = not obj\n"
        "    elif isinstance(obj, int):\n"
        "        obj = rng.getrandbits(32)\n"
        "    elif isinstance(obj, float):\n"
        "        obj = rng.uniform(-1e6, 1e6)\n"
        "    elif isinstance(obj, str):\n"
        "        obj = 'v' + str(rng.getrandbits(32))\n"
        "    out = json.dumps(obj)\n"
        "    if not out:\n"
        "        return data\n"
        "    if out[0] != open_char:\n"
        "        return data\n"
        "    encoded = out.encode('utf-8')\n"
        "    if len(encoded) > max_size:\n"
        "        encoded = encoded[:max_size]\n"
        "    return encoded\n"
    )


def _emit_python_http_request() -> str:
    """Return the Python code for the HTTP request custom mutator."""
    return (
        "import random\n\n\n"
        "def CustomMutator(data: bytes, max_size: int, seed: int) -> bytes:\n"
        "    try:\n"
        "        text = data.decode('utf-8')\n"
        "    except UnicodeDecodeError:\n"
        "        return data\n"
        "    lines = text.split('\\r\\n')\n"
        "    if len(lines) < 3:\n"
        "        return data\n"
        "    request_line = lines[0]\n"
        "    parts = request_line.split(' ')\n"
        "    if len(parts) < 3 or not parts[2].startswith('HTTP/'):\n"
        "        return data\n"
        "    rng = random.Random(seed)\n"
        "    path = parts[1]\n"
        "    if path.startswith('/'):\n"
        "        path = path[1:]\n"
        "    segments = path.split('/')\n"
        "    if segments:\n"
        "        i = rng.randrange(len(segments))\n"
        "        segments[i] = 'x' + str(rng.getrandbits(16))\n"
        "    new_path = '/' + '/'.join(segments)\n"
        "    parts[1] = new_path\n"
        "    new_request_line = ' '.join(parts)\n"
        "    header_lines = lines[1:]\n"
        "    header_lines = [h for h in header_lines if h]\n"
        "    new_headers = []\n"
        "    for header in header_lines:\n"
        "        if ':' in header:\n"
        "            name, value = header.split(':', 1)\n"
        "            value = value.strip()\n"
        "            value = 'h' + str(rng.getrandbits(16))\n"
        "            new_headers.append(name + ': ' + value)\n"
        "        else:\n"
        "            new_headers.append(header)\n"
        "    body = lines[-1] if lines else ''\n"
        "    if body:\n"
        "        body = body + 'b' + str(rng.getrandbits(16))\n"
        "    out = new_request_line\n"
        "    if new_headers:\n"
        "        out += '\\r\\n' + '\\r\\n'.join(new_headers)\n"
        "    out += '\\r\\n\\r\\n'\n"
        "    if body:\n"
        "        out += body\n"
        "    encoded = out.encode('utf-8')\n"
        "    if len(encoded) > max_size:\n"
        "        encoded = encoded[:max_size]\n"
        "    return encoded\n"
    )


def _emit_python_sql_like() -> str:
    """Return the Python code for the SQL-like custom mutator."""
    return (
        "import random\n\n\n"
        "def CustomMutator(data: bytes, max_size: int, seed: int) -> bytes:\n"
        "    try:\n"
        "        text = data.decode('utf-8')\n"
        "    except UnicodeDecodeError:\n"
        "        return data\n"
        "    text = text.strip()\n"
        "    if not text.endswith(';'):\n"
        "        return data\n"
        "    body = text[:-1].strip()\n"
        "    if 'from' not in body.lower() or 'select' not in body.lower():\n"
        "        return data\n"
        "    rng = random.Random(seed)\n"
        "    words = body.split()\n"
        "    if len(words) > 2:\n"
        "        i = rng.randrange(1, len(words) - 1)\n"
        "        words[i] = 'col' + str(rng.getrandbits(16))\n"
        "    new_body = ' '.join(words)\n"
        "    out = new_body + ';'\n"
        "    encoded = out.encode('utf-8')\n"
        "    if len(encoded) > max_size:\n"
        "        encoded = encoded[:max_size]\n"
        "    return encoded\n"
    )


def _emit_python_xml_html() -> str:
    """Return the Python code for the XML/HTML custom mutator."""
    return (
        "import random\n\n\n"
        "def CustomMutator(data: bytes, max_size: int, seed: int) -> bytes:\n"
        "    try:\n"
        "        text = data.decode('utf-8')\n"
        "    except UnicodeDecodeError:\n"
        "        return data\n"
        "    text = text.strip()\n"
        "    if not text.startswith('<') or not text.endswith('>'):\n"
        "        return data\n"
        "    inner = text[1:-1]\n"
        "    if '<' in inner or '>' in inner:\n"
        "        return data\n"
        "    rng = random.Random(seed)\n"
        "    chars = list(inner)\n"
        "    if chars:\n"
        "        for _ in range(max(1, len(chars))):\n"
        "            i = rng.randrange(len(chars))\n"
        "            chars[i] = chr(rng.getrandbits(8))\n"
        "    new_inner = ''.join(chars)\n"
        "    out = '<' + new_inner + '>'\n"
        "    encoded = out.encode('utf-8')\n"
        "    if len(encoded) > max_size:\n"
        "        encoded = encoded[:max_size]\n"
        "    return encoded\n"
    )


def _emit_python_line_protocol() -> str:
    """Return the Python code for the line protocol custom mutator."""
    return (
        "import random\n\n\n"
        "def CustomMutator(data: bytes, max_size: int, seed: int) -> bytes:\n"
        "    try:\n"
        "        text = data.decode('utf-8')\n"
        "    except UnicodeDecodeError:\n"
        "        return data\n"
        "    text = text.strip()\n"
        "    if not text:\n"
        "        return data\n"
        "    if ',' not in text or ' ' not in text:\n"
        "        return data\n"
        "    measurement_part, field_part = text.split(' ', 1)\n"
        "    if '=' not in field_part:\n"
        "        return data\n"
        "    rng = random.Random(seed)\n"
        "    tags = measurement_part.split(',')[1:]\n"
        "    if tags:\n"
        "        i = rng.randrange(len(tags))\n"
        "        tags[i] = 't' + str(rng.getrandbits(16)) + '=v'\n"
        "    new_measurement = measurement_part.split(',')[0]\n"
        "    if tags:\n"
        "        new_measurement += ',' + ','.join(tags)\n"
        "    value = field_part.split('=', 1)[1]\n"
        "    new_value = str(rng.getrandbits(16))\n"
        "    new_field = field_part.split('=', 1)[0] + '=' + new_value\n"
        "    out = new_measurement + ' ' + new_field\n"
        "    encoded = out.encode('utf-8')\n"
        "    if len(encoded) > max_size:\n"
        "        encoded = encoded[:max_size]\n"
        "    return encoded\n"
    )


def list_supported_formats() -> list[FormatKind]:
    """Return the list of supported format kinds."""
    return ["json", "tlv_binary", "http_request", "sql_like", "xml_html", "line_protocol"]


def export_mutator_bank(
    out_dir: Path,
    formats: list[FormatKind] | None = None,
) -> list[CustomMutatorArtifact]:
    """Export the custom mutator bank to ``out_dir`` and return the artifacts."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    selected = formats if formats is not None else list_supported_formats()

    artifacts: list[CustomMutatorArtifact] = []
    for format_kind in selected:
        c_artifact = emit_c_custom_mutator(format_kind)
        python_artifact = emit_python_custom_mutator(format_kind)
        artifacts.append(c_artifact)
        artifacts.append(python_artifact)

        c_path = out_dir / c_artifact.filename
        c_path.write_text(c_artifact.code, encoding="utf-8")

        python_path = out_dir / python_artifact.filename
        python_path.write_text(python_artifact.code, encoding="utf-8")

    return artifacts
