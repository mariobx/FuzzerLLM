export interface ParsedUri {
  scheme: string;
  host: string;
  port: number | null;
  path: string;
  query: Record<string, string>;
}

export function parseStrictUri(raw: string): ParsedUri {
  if (raw.length > 4096) {
    throw new RangeError("URI exceeds max length");
  }
  const schemeIdx = raw.indexOf("://");
  if (schemeIdx <= 0) {
    throw new SyntaxError("Missing URI scheme");
  }
  const scheme = raw.slice(0, schemeIdx).toLowerCase();
  if (!/^[a-z][a-z0-9+.-]*$/.test(scheme)) {
    throw new SyntaxError("Invalid scheme characters");
  }
  const rest = raw.slice(schemeIdx + 3);
  const pathIdx = rest.indexOf("/");
  const authority = pathIdx >= 0 ? rest.slice(0, pathIdx) : rest;
  const pathAndQuery = pathIdx >= 0 ? rest.slice(pathIdx) : "/";
  if (!authority) {
    throw new SyntaxError("Empty host authority");
  }
  const colonIdx = authority.lastIndexOf(":");
  let host = authority;
  let port: number | null = null;
  if (colonIdx >= 0) {
    host = authority.slice(0, colonIdx);
    const portNum = Number(authority.slice(colonIdx + 1));
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new RangeError("Invalid port");
    }
    port = portNum;
  }
  const qIdx = pathAndQuery.indexOf("?");
  const path = qIdx >= 0 ? pathAndQuery.slice(0, qIdx) : pathAndQuery;
  const query: Record<string, string> = {};
  if (qIdx >= 0) {
    for (const pair of pathAndQuery.slice(qIdx + 1).split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      const k = decodeURIComponent(eq >= 0 ? pair.slice(0, eq) : pair);
      const v = eq >= 0 ? decodeURIComponent(pair.slice(eq + 1)) : "";
      query[k] = v;
    }
  }
  return { scheme, host, port, path, query };
}
