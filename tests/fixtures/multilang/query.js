export function parseQuery(raw) {
  if (!raw || raw.length === 0) {
    return {};
  }
  const out = {};
  for (const part of raw.split("&")) {
    const [k, v] = part.split("=");
    if (k) out[k] = v || "";
  }
  return out;
}
