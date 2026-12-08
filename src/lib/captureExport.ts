import type { CapturedBodyPayload, HttpHeaderSummary, TrackedRequest } from "../types/surge.ts";
import { isSensitiveHttpHeader, sanitizeInspectionText, sanitizeInspectionUrl } from "./format.ts";

type CapturedPair = { req?: CapturedBodyPayload | null; res?: CapturedBodyPayload | null };

const MASK = "••••••••";
const PRIVATE_HEADER = /api[-_]?key|authorization|(?:^|[-_])(?:auth|session|credential|password|cookie)(?:$|[-_])/i;

export function formatEndpoint(host?: string | null, port?: number | null): string {
  if (!host) return "—";
  if (!port) return host;
  return (host.includes(":") && !host.startsWith("[") ? "[" + host + "]" : host) + ":" + port;
}

function safeHeaders(headers: HttpHeaderSummary[]) {
  return headers.map(({ name, value, sensitive }) => ({
    name,
    value: sensitive || isSensitiveHttpHeader(name) || PRIVATE_HEADER.test(name) ? MASK
      : /^(?:location|referer|content-location)$/i.test(name) && value.startsWith("/")
        ? sanitizeInspectionUrl(value) : sanitizeInspectionText(value),
  }));
}

function requestUrl(req: TrackedRequest) {
  const scheme = req.http?.mitmDecrypted || req.targetPort === 443 ? "https:" : "http:";
  const url = req.http?.sanitizedUrl || req.http?.sanitizedPath || "/";
  if (/^https?:\/\//i.test(url)) return sanitizeInspectionUrl(url);
  if (url.startsWith("//")) return sanitizeInspectionUrl(scheme + url);
  const endpoint = formatEndpoint(req.targetHost || req.targetIp, req.targetPort);
  return sanitizeInspectionUrl(scheme + "//" + endpoint + "/" + url.replace(/^\//, ""));
}

function decodeBodyText(body: CapturedBodyPayload): string | null {
  if (body.isBinary || (body.contentEncoding && body.contentEncoding.toLowerCase() !== "identity")) return null;
  try {
    const bytes = Uint8Array.from(atob(body.bytesBase64), (char) => char.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function buildHarArchive(requests: TrackedRequest[], bodies?: Map<string, CapturedPair>): string {
  const entries = requests.flatMap((req) => {
    const http = req.http;
    if (!http) return [];
    const { req: body, res: responseBody } = bodies?.get(req.id) ?? {};
    const postText = body ? decodeBodyText(body) : null;
    const responseText = responseBody ? decodeBodyText(responseBody) : null;
    const duration = Math.max(0, req.durationMs);
    const wait = http.timingTtfbMs == null ? -1 : Math.max(0, http.timingTtfbMs);
    const receive = req.status === "completed" && wait >= 0 ? Math.max(0, duration - wait) : 0;
    const url = requestUrl(req);
    const responseHeaders = safeHeaders(http.responseHeaders);
    const started = Date.parse(req.startTime);
    return [{
      startedDateTime: new Date(Number.isFinite(started) ? started : 0).toISOString(),
      time: Math.max(0, wait) + receive,
      request: {
        method: http.method, url, httpVersion: http.protocolVersion, cookies: [],
        headers: safeHeaders(http.requestHeaders), queryString: [], headersSize: -1,
        bodySize: body?.totalBytes ?? http.requestBodySize ?? -1,
        ...(body && { postData: {
          mimeType: sanitizeInspectionText(body.contentType || http.requestContentType || "application/octet-stream"),
          text: postText ?? body.bytesBase64,
          ...(postText === null && { _encoding: "base64" }),
          _truncated: body.truncated,
        } }),
      },
      response: {
        status: http.statusCode ?? 0, statusText: sanitizeInspectionText(http.statusText ?? ""),
        httpVersion: http.protocolVersion, cookies: [], headers: responseHeaders,
        content: {
          size: responseBody?.totalBytes ?? http.responseBodySize ?? 0,
          mimeType: sanitizeInspectionText(responseBody?.contentType || http.contentType || "application/octet-stream"),
          ...(responseBody && { text: responseText ?? responseBody.bytesBase64, _truncated: responseBody.truncated }),
          ...(responseBody && responseText === null && { encoding: "base64" }),
        },
        redirectURL: responseHeaders.find(({ name }) => name.toLowerCase() === "location")?.value ?? "",
        headersSize: -1, bodySize: responseBody?.totalBytes ?? http.responseBodySize ?? -1,
      },
      cache: {},
      timings: { blocked: -1, dns: -1, connect: -1, send: 0, wait, receive, ssl: -1 },
      ...(req.targetIp && { serverIPAddress: req.targetIp }),
      _surgeDurationMs: duration,
    }];
  });
  const connections = requests.flatMap((req) => req.http ? [] : [{
    target: sanitizeInspectionText(formatEndpoint(req.targetHost || req.targetIp, req.targetPort)),
    network: req.network, status: req.status, startedDateTime: req.startTime,
    uploadBytes: req.uploadBytes, downloadBytes: req.downloadBytes, durationMs: req.durationMs,
  }]);
  return JSON.stringify({ log: {
    version: "1.2", creator: { name: "Surge for Windows", version: "1" }, entries,
    ...(connections.length > 0 && { _surgeConnections: connections }),
  } }, null, 2);
}

function shellQuote(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

export function buildSanitizedCurl(req: TrackedRequest, reqBody?: CapturedBodyPayload | null): string {
  if (!req.http) return "";
  const headers = safeHeaders(req.http.requestHeaders);
  const command = ["curl", "--request", shellQuote(req.http.method)];
  const note = ["# 敏感头和 URL 凭据已脱敏，请按需填入实际值。"];
  for (const { name, value } of headers) {
    // Let cURL calculate framing for the exact bytes being replayed.
    if (/^(?:content-length|transfer-encoding)$/i.test(name) || !/^[!#$%&'*+.^_|~0-9A-Za-z-]+$/.test(name)) continue;
    command.push("--header", shellQuote(name + ": " + value.replace(/[\r\n]+/g, " ")));
  }
  let pipe = "";
  if (reqBody) {
    const bodyText = decodeBodyText(reqBody);
    if (bodyText !== null && !bodyText.includes("\0") && !bodyText.startsWith("@")) {
      command.push("--data-binary", shellQuote(bodyText));
    } else {
      pipe = "printf '%s' " + shellQuote(reqBody.bytesBase64) + " | base64 -d | ";
      command.push("--data-binary", "@-");
    }
    if (reqBody.truncated) note.push("# 请求体已截断，命令只包含捕获的字节。");
  }
  command.push("--", shellQuote(requestUrl(req)));
  return [...note, pipe + command.join(" ")].join("\n");
}

export function formatHexDump(base64: string, maxBytes = Number.MAX_SAFE_INTEGER): string {
  const bytes = atob(base64);
  const length = Math.min(bytes.length, Math.max(0, Math.floor(maxBytes)));
  const lines: string[] = [];
  for (let offset = 0; offset < length; offset += 16) {
    const row = bytes.slice(offset, Math.min(length, offset + 16));
    const hex = Array.from(row, (char) => char.charCodeAt(0).toString(16).padStart(2, "0"));
    const columns = hex.slice(0, 8).join(" ").padEnd(23) + "  " + hex.slice(8).join(" ").padEnd(23);
    const ascii = row.replace(/[^\x20-\x7e]/g, ".");
    lines.push(offset.toString(16).padStart(8, "0") + "  " + columns + "  |" + ascii + "|");
  }
  return lines.join("\n");
}
