import assert from "node:assert/strict";
import test from "node:test";
import { readHostSection, replaceHostSection, updateGeneralKeys, updateMitmKeys } from "../src/lib/confEditor.ts";
import { buildHarArchive, buildSanitizedCurl, formatHexDump } from "../src/lib/captureExport.ts";

const managed = "#!MANAGED-CONFIG https://example.test/config?key=fixture interval=3600";
const untouched = [
  "[Proxy]", "Cafe = ss, 127.0.0.1, 8080, password=<redacted:4>", "",
  "[Rule]", "DOMAIN,example.test,Cafe", "FINAL,DIRECT", "",
  "[Script]", "trace = type=http-request, pattern=^https://example.test/, script-path=trace.js",
].join("\r\n");

test("General changes keep the BOM, managed header, CRLF, comments, blank lines and other sections byte-for-byte", () => {
  const general = [
    "[General] ; settings",
    "  HTTP-listen  =  127.0.0.1:6152  # keep comment",
    "doh-server = https://dns.example.test/query ; resolver",
    "; keep standalone",
    "",
    "extra = \"https://example.test/#path with ; chars\"",
    "",
  ].join("\r\n") + "\r\n";
  const original = "\uFEFF" + managed + "\r\n\r\n" + general + untouched;
  const expected = original.replace("127.0.0.1:6152", "0.0.0.0:6152")
    .replace("https://dns.example.test/query", "https://dns.google/dns-query")
    .replace("\r\n\r\n[Proxy]", "\r\nipv6 = true\r\n\r\n[Proxy]");
  assert.equal(updateGeneralKeys(original, {
    "http-listen": "0.0.0.0:6152", "encrypted-dns-server": "https://dns.google/dns-query", ipv6: "true",
  }), expected);
  assert.equal(updateGeneralKeys(original, {}), original);
});

test("MITM updates handle duplicate sections and promote inline comments when removing keys", () => {
  const original = [
    "[MITM]", "  hostname = old.example.test  # keep earlier comment", "h2 = false",
    "  ; comment with trailing spaces  ", "", "[Proxy]", "secret = <redacted:1>", "",
    "[mitm]", "hostname = %APPEND% keep.example.test // keep trailing comment",
    "ca-passphrase = <redacted:2>", "",
  ].join("\n");
  const expected = original.replace("hostname = old.example.test  ", "")
    .replace("h2 = false\n", "")
    .replace("%APPEND% keep.example.test", "new.example.test");
  assert.equal(updateMitmKeys(original, { hostname: "new.example.test", h2: null }), expected);
  assert.equal(updateMitmKeys("[MITM]\nh2=false", { h2: "true" }), "[MITM]\nh2=true");
});

test("missing sections are appended using the original line endings and final newline style", () => {
  assert.equal(updateGeneralKeys(managed + "\r\n\r\n[Rule]\r\nFINAL,DIRECT", { ipv6: "true" }),
    managed + "\r\n\r\n[Rule]\r\nFINAL,DIRECT\r\n\r\n[General]\r\nipv6 = true");
  assert.equal(updateMitmKeys("[Rule]\nFINAL,DIRECT\n", { hostname: "example.test" }), "[Rule]\nFINAL,DIRECT\n\n[MITM]\nhostname = example.test\n");
  assert.equal(replaceHostSection("", []), "");
  assert.equal(replaceHostSection("", [{ pattern: "dev.test", value: "127.0.0.1" }]), "[Host]\ndev.test = 127.0.0.1");
});

test("Hosts updates preserve surrounding sections, existing row formatting and all comments", () => {
  const original = [
    managed, "", "[Host] # local mappings", "dev.internal = 10.0.12.8 ; staging",
    "# standalone", "drop.internal  = 127.0.0.1  // local fixture", "", untouched,
  ].join("\r\n");
  assert.deepEqual(readHostSection(original), [
    { pattern: "dev.internal", value: "10.0.12.8" },
    { pattern: "drop.internal", value: "127.0.0.1" },
  ]);
  assert.equal(replaceHostSection(original, readHostSection(original)), original);
  assert.equal(replaceHostSection(original, [
    { pattern: "dev.internal", value: "10.0.12.9" },
    { pattern: "*.test", value: "server:223.5.5.5" },
  ]), [
    managed, "", "[Host] # local mappings", "dev.internal = 10.0.12.9 ; staging",
    "# standalone", "// local fixture", "*.test = server:223.5.5.5", "", untouched,
  ].join("\r\n"));
});

const req = {
  id: "fixture",
  targetHost: "example.test",
  targetPort: 443,
  targetIp: "203.0.113.9",
  status: "completed",
  network: "TCP",
  uploadBytes: 50,
  downloadBytes: 80,
  startTime: "2026-12-08T00:00:00Z",
  durationMs: 70,
  http: {
    protocolVersion: "HTTP/2", method: "POST", statusCode: 302, statusText: "Found",
    mitmDecrypted: true, timingTtfbMs: 38,
    sanitizedUrl: "https://login:secret@example.test/api?q=querySecret",
    requestContentType: "application/json", requestBodySize: 17, responseBodySize: 2,
    requestHeaders: [
      { name: "Authorization", value: "Bearer SUPER_SECRET", sensitive: false },
      { name: "Cookie", value: "PRIVATE_COOKIE" },
      { name: "X-Custom", value: "sensitive flag secret", sensitive: true },
      { name: "X-Test", value: "safe ' $(echo fixture)" },
      { name: "Content-Length", value: "999" },
    ],
    responseHeaders: [
      { name: "Set-Cookie", value: "responseSecret" },
      { name: "Location", value: "/next?token=redirectSecret" },
    ],
  },
};
const body = {
  requestId: req.id, phase: "request", contentType: "application/json", contentEncoding: null,
  totalBytes: 17, capturedBytes: 12, truncated: true, isBinary: false, textPreview: '{"foo":"a"}',
  bytesBase64: Buffer.from('{"foo":"a"}').toString("base64"),
};

test("HAR 1.2 masks sensitive header values and preserves optional binary, timing and tunnel metadata", () => {
  const res = { ...body, phase: "response", contentType: "application/octet-stream", totalBytes: 2,
    capturedBytes: 2, truncated: false, bytesBase64: "/wA=", isBinary: true };
  const tunnel = { ...req, id: "tunnel", network: "UDP", targetPort: 53, http: undefined };
  const output = buildHarArchive([req, tunnel], new Map([[req.id, { req: body, res }]]));
  assert.doesNotMatch(output, /SUPER_SECRET|PRIVATE_COOKIE|sensitive flag secret|responseSecret|querySecret|redirectSecret|login:/);
  const { log } = JSON.parse(output);
  assert.equal(log.version, "1.2");
  assert.equal(log.entries.length, 1);
  assert.equal(log._surgeConnections[0].network, "UDP");
  const [entry] = log.entries;
  assert.equal(entry.request.headers[0].value, "••••••••");
  assert.equal(entry.request.url, "https://example.test/api");
  assert.equal(entry.request.bodySize, 17);
  assert.equal(entry.request.postData.text, '{"foo":"a"}');
  assert.equal(entry.request.postData._truncated, true);
  assert.equal(entry.response.redirectURL, "/next");
  assert.equal(entry.response.content.encoding, "base64");
  assert.equal(entry.response.content.text, "/wA=");
  assert.equal(entry.time, 70);
  assert.equal(entry.timings.wait, 38);
  assert.equal(entry.timings.receive, 32);
  const { log: metadataOnly } = JSON.parse(buildHarArchive([req]));
  assert.equal(metadataOnly.entries[0].request.postData, undefined);
  assert.equal(metadataOnly.entries[0].response.content.text, undefined);
});

test("cURL quotes shell literals, masks credentials and recomputes length for captured bytes", () => {
  const output = buildSanitizedCurl(req, body);
  assert.doesNotMatch(output, /SUPER_SECRET|PRIVATE_COOKIE|querySecret|sensitive flag secret|Content-Length/);
  assert.ok(output.includes("Authorization: ••••••••"));
  assert.ok(output.includes("cURL") || output.includes("curl "));
  assert.ok(output.includes("X-Test: safe '\\'' $(echo fixture)"));
  assert.ok(output.includes("截断"));
  assert.ok(output.includes("--data-binary '{\"foo\":\"a\"}'"));
  const binary = buildSanitizedCurl(req, { ...body, isBinary: true, bytesBase64: "AAEC" });
  assert.ok(binary.includes("printf '%s' 'AAEC' | base64 -d | curl"));
  assert.ok(binary.includes("--data-binary @-"));
  assert.equal(buildSanitizedCurl({ ...req, http: undefined }), "");
});

test("Hex Dump aligns a 16-byte row and handles an incomplete capped row", () => {
  const base64 = Buffer.concat([Buffer.from("01234567ABCDEFGH"), Buffer.from([0, 0xff, 32])]).toString("base64");
  const [first, second] = formatHexDump(base64, 18).split("\n");
  assert.equal(first, "00000000  30 31 32 33 34 35 36 37  41 42 43 44 45 46 47 48  |01234567ABCDEFGH|");
  assert.match(second, /^00000010  00 ff\s+\|\.\.\|$/);
  assert.equal(formatHexDump(base64, 0), "");
});
