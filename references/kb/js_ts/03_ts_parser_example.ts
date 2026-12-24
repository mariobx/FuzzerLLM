import { FuzzedDataProvider } from "@jazzer.js/core";
import { parsePacket } from "./packet_parser";

export function fuzz(data: Buffer): void {
  if (data.length < 2) {
    return;
  }
  const provider = new FuzzedDataProvider(data);
  const version = provider.consumeIntegralInRange(0, 15);
  const payload = provider.consumeRemainingAsBytes();
  try {
    parsePacket(version, Buffer.from(payload));
  } catch (err) {
    if (err instanceof RangeError) {
      return;
    }
    throw err;
  }
}
