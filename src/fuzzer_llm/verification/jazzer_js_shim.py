from __future__ import annotations

from pathlib import Path

JAZZER_JS_SHIM_SOURCE: str = '''\
"use strict";

class FuzzedDataProvider {
  constructor(data) {
    if (typeof data === "string") {
      this._buffer = Buffer.from(data, "utf8");
    } else if (data && typeof data === "object" && typeof data.slice === "function") {
      this._buffer = Buffer.from(data);
    } else {
      this._buffer = Buffer.alloc(0);
    }
    this._offset = 0;
  }

  remainingBytes() {
    return this._buffer.length - this._offset;
  }

  _readByte() {
    if (this._offset >= this._buffer.length) {
      return 0;
    }
    return this._buffer[this._offset++];
  }

  consumeBoolean() {
    return (this._readByte() & 1) === 1;
  }

  consumeIntegral(maxBytes) {
    if (typeof maxBytes !== "number" || maxBytes < 1) {
      maxBytes = 1;
    }
    const length = Math.min(Math.floor(maxBytes), this.remainingBytes());
    let result = 0;
    for (let i = 0; i < length; i++) {
      result = result * 256 + this._readByte();
    }
    return result;
  }

  consumeIntegralInRange(min, max) {
    if (typeof min !== "number" || typeof max !== "number") {
      return 0;
    }
    const range = max - min;
    if (range <= 0) {
      return min;
    }
    const bytesNeeded = Math.ceil(Math.log2(range + 1) / 8);
    const value = this.consumeIntegral(bytesNeeded);
    return min + (value % (range + 1));
  }

  consumeNumber() {
    const bytes = this.consumeIntegral(8);
    const sign = bytes & 0x80000000 ? -1 : 1;
    const exponent = (bytes >> 20) & 0x7ff;
    const mantissa = bytes & 0xfffff;
    if (exponent === 0 && mantissa === 0) {
      return 0;
    }
    if (exponent === 0) {
      return sign * Math.pow(2, -1022) * (mantissa / 1048576);
    }
    if (exponent === 0x7ff) {
      return mantissa === 0 ? Infinity : NaN;
    }
    return sign * Math.pow(2, exponent - 1023) * (1 + mantissa / 1048576);
  }

  consumeFloat() {
    return this.consumeNumber();
  }

  consumeProbabilityFloat() {
    return this.consumeIntegral(4) / 4294967296;
  }

  consumeBytes(maxLength) {
    if (typeof maxLength !== "number" || maxLength < 0) {
      maxLength = 0;
    }
    const length = Math.min(Math.floor(maxLength), this.remainingBytes());
    const result = this._buffer.slice(this._offset, this._offset + length);
    this._offset += length;
    return result;
  }

  consumeRemainingAsBytes() {
    return this.consumeBytes(this.remainingBytes());
  }

  consumeString(maxLength, encoding) {
    if (typeof maxLength !== "number" || maxLength < 0) {
      maxLength = 0;
    }
    const bytes = this.consumeBytes(maxLength);
    try {
      return bytes.toString(encoding || "utf8");
    } catch {
      return bytes.toString("utf8");
    }
  }

  consumeRemainingAsString(encoding) {
    return this.consumeString(this.remainingBytes(), encoding);
  }

  consumeStringArray(maxArrayLength, maxStringLength, encoding) {
    const result = [];
    const limit = Math.min(
      Math.floor(maxArrayLength),
      Math.floor(this.remainingBytes())
    );
    for (let i = 0; i < limit && result.length < Math.floor(maxArrayLength); i++) {
      const str = this.consumeString(maxStringLength, encoding);
      if (str.length === 0) {
        break;
      }
      result.push(str);
    }
    return result;
  }

  pickValue(array) {
    if (!Array.isArray(array) || array.length === 0) {
      return undefined;
    }
    const index = this.consumeIntegralInRange(0, array.length - 1);
    return array[index];
  }
}

module.exports = { FuzzedDataProvider };
'''

_PACKAGE_JSON: str = '{"name": "@jazzer.js/core", "main": "index.js"}'


def install_jazzer_js_shim(work_dir: Path) -> Path:
    """Write offline @jazzer.js/core shim under work_dir/node_modules/@jazzer.js/core/ and return index.js path."""
    core_dir = work_dir / "node_modules" / "@jazzer.js" / "core"
    core_dir.mkdir(parents=True, exist_ok=True)
    package_json_path = core_dir / "package.json"
    index_path = core_dir / "index.js"
    package_json_path.write_text(_PACKAGE_JSON, encoding="utf-8")
    index_path.write_text(JAZZER_JS_SHIM_SOURCE, encoding="utf-8")
    return index_path
