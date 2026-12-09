import assert from "node:assert/strict";
import test from "node:test";
import {
  buildRefreshFeedback, formatFingerprint, formatProtocolLabel, formatScriptPhase, isSensitiveHttpHeader,
  sanitizeInspectionPattern, sanitizeInspectionText, sanitizeInspectionUrl, sanitizeRemoteRule, sanitizeRemoteText, sanitizeRemoteUrl,
} from "../src/lib/format.ts";
import { parseModuleArguments } from "../src/lib/sgmodule.ts";
import { isDirectPolicy, isReject, isRejectPolicy, policyTone } from "../src/lib/policy.ts";

test("formats the VLESS protocol label", () => {
  assert.equal(formatProtocolLabel("vless"), "VLESS");
});

test("formats ShadowTLS and SSH protocol labels", () => {
  assert.equal(formatProtocolLabel("shadowtls"), "ShadowTLS");
  assert.equal(formatProtocolLabel("ssh"), "SSH");
});

test("policy tones distinguish direct, reject variants, and proxy policies", () => {
  assert.equal(policyTone("direct"), "green");
  assert.equal(policyTone("reject"), "red");
  assert.equal(policyTone("REJECT-DROP"), "red");
  assert.equal(policyTone("Proxy"), "accent");
  assert.ok(isDirectPolicy("DIRECT"));
  assert.ok(isRejectPolicy("reject-no-drop"));
  assert.ok(isReject("REJECT-TINYGIF"));
  assert.ok(!isRejectPolicy("rejected"));
  assert.ok(!isDirectPolicy("DIRECT-HK"));
});

test("remote labels omit userinfo, query, fragment, and sensitive path segments", () => {
  const input = "https://alice:very%20private@example.com:8443/alice/secret?token=private#fragment";
  assert.equal(sanitizeRemoteUrl(input), "example.com:8443/•••/secret");
  assert.equal(
    sanitizeRemoteUrl("https://example.com/sub/short/%61pi/value/rules.list"),
    "example.com/sub/•••/•••/•••/rules.list",
  );
  assert.equal(sanitizeRemoteUrl("example.com:8443/.../rules.list"), "example.com:8443/.../rules.list");
  assert.equal(sanitizeRemoteUrl("ftp://example.com/file"), "远程资源");
  assert.equal(sanitizeRemoteUrl("mailto:alice@example.com"), "远程资源");
  assert.equal(sanitizeRemoteUrl("/private/local.list"), "远程资源");
  assert.equal(sanitizeRemoteUrl(""), "远程资源");
});

test("collapsed remote paths preserve safe filenames and existing redactions", () => {
  assert.equal(sanitizeRemoteUrl("raw.githubusercontent.com/.../direct.txt"), "raw.githubusercontent.com/.../direct.txt");
  assert.equal(sanitizeRemoteUrl("example.com/.../•••"), "example.com/.../•••");
  assert.equal(sanitizeRemoteUrl("example.com/.../a1b2c3d4e5f6"), "example.com/.../•••");
  assert.equal(
    sanitizeRemoteRule("RULE-SET,raw.githubusercontent.com/.../direct.txt,DIRECT"),
    "RULE-SET, raw.githubusercontent.com/.../direct.txt, DIRECT",
  );
});

test("subscription prefixes, API versions, and lowercase tokens redact credentials", () => {
  assert.equal(sanitizeRemoteUrl("https://example.com/sub/shorttok?token=secret"), "example.com/sub/•••");
  assert.equal(sanitizeRemoteUrl("https://example.com/subscribe/a1b2c3d4e5f6/nodes.list"), "example.com/subscribe/•••/nodes.list");
  assert.equal(sanitizeRemoteUrl("https://example.com/api/v1/shorttok/nodes.list"), "example.com/api/•••/•••/nodes.list");
  assert.equal(sanitizeRemoteUrl("https://example.com/resources/abcdefgh123/list"), "example.com/resources/•••/list");
  assert.equal(sanitizeRemoteUrl("https://example.com/list4?target=surge&ver=4&udp=1"), "example.com/list4");
});

test("remote text preserves surrounding punctuation and IPv6 brackets", () => {
  assert.equal(
    sanitizeRemoteText("[Fetch (https://example.com/sub/shorttok?token=secret)], retry https://[2001:db8::1], later"),
    "[Fetch (example.com/sub/•••)], retry [2001:db8::1], later",
  );
  assert.equal(sanitizeRemoteText("https://example.com/rules(v1).list)"), "example.com/rules(v1).list)");
});

test("HTTP and script previews redact absolute URLs, local paths, regex URLs, and header text", () => {
  assert.equal(sanitizeInspectionUrl("https://user:pw@example.com/api/short?token=private#anchor"), "https://example.com/api/•••");
  assert.equal(sanitizeInspectionUrl("//user:pw@example.com/path?a=b"), "//example.com/path");
  assert.equal(sanitizeInspectionUrl("/api/short?token=private"), "/api/•••");
  assert.equal(sanitizeInspectionUrl("scripts\\hello.js?token=private"), "scripts/hello.js");
  assert.equal(sanitizeInspectionText("redirect https?:\\/\\/user:pw@example.com/path?token=private"), "redirect example.com/path");
  assert.equal(sanitizeInspectionText("GET /hello?a=short&b=private"), "GET /hello?a=•••&b=•••");
  assert.equal(sanitizeInspectionText("X-Api-Key: private\nBearer secret"), "X-Api-Key: ••••••••\nBearer ••••••••");
  assert.equal(sanitizeInspectionText("metadata: X-Api-Key: private"), "metadata: X-Api-Key: ••••••••");
  assert.ok(isSensitiveHttpHeader("SET-COOKIE"));
  assert.ok(isSensitiveHttpHeader("x-refresh-token"));
  assert.ok(!isSensitiveHttpHeader("content-type"));
});

test("rewrite patterns preserve regex syntax and suppress literal credentials", () => {
  const pattern = String.raw`^https?://(?:api\.)?example\.com/v1/(a|b)$`;
  assert.equal(sanitizeInspectionPattern(pattern), pattern);
  assert.equal(
    sanitizeInspectionPattern("^https://user:private@example.com/token/short$"),
    "^https://•••@example.com/token/•••$",
  );
});

test("module arguments and descriptions follow Surge quoting and merge semantics", () => {
  const text = [
    '\uFEFF#!arguments=group:"A,B", matcher:(x,y), extra:yes',
    '#!arguments=extra:no, escaped:a\\,b, empty:',
    '#!arguments-desc=group:"Primary, or backup", matcher:Nested value',
  ].join("\r\n");
  const { defaults, argumentsDesc, descriptions } = parseModuleArguments(text);
  assert.deepEqual(Object.fromEntries(defaults), { group: "A,B", matcher: "(x,y)", extra: "no", escaped: "a\\,b", empty: "" });
  assert.equal(argumentsDesc, 'group:"Primary, or backup", matcher:Nested value');
  assert.deepEqual(Object.fromEntries(descriptions), { group: "Primary, or backup", matcher: "Nested value" });
});

test("fingerprint and script phase labels retain the information needed for inspection", () => {
  assert.equal(formatFingerprint("abcdef0123456789".repeat(4)), "abcdef012345…23456789");
  assert.equal(formatFingerprint("ABCD"), "ABCD");
  assert.equal(formatScriptPhase("request"), "REQ");
  assert.equal(formatScriptPhase("http-response"), "RESP");
  assert.equal(formatScriptPhase("cron"), "cron");
});

const result = {
  trigger: "manual-all",
  profileRevision: 2,
  checkedCount: 0,
  updatedCount: 0,
  notModifiedCount: 0,
  fallbackCount: 0,
  errorCount: 0,
  reloaded: false,
  reloadError: null,
  snapshot: { revision: 3, syncing: false, items: [], summary: {} },
};

test("manual refresh feedback distinguishes updates, HTTP 304, and an empty scope", () => {
  assert.deepEqual(buildRefreshFeedback(result), { tone: "gray", message: "没有可刷新的外部资源" });
  const unchanged = { ...result, checkedCount: 2, notModifiedCount: 2 };
  assert.deepEqual(buildRefreshFeedback(unchanged), {
    tone: "gray",
    message: "全部 2 项无变更（304），沿用本地缓存",
  });
  assert.equal(buildRefreshFeedback({ ...unchanged, trigger: "background" }), null);
  assert.deepEqual(buildRefreshFeedback({ ...unchanged, updatedCount: 1, notModifiedCount: 1, reloaded: true }), {
    tone: "green",
    message: "已更新 1 项，1 项无变更（304） · 已热重载",
  });
});

test("refresh failures report the observed outcomes and redact reload errors", () => {
  assert.deepEqual(buildRefreshFeedback({ ...result, checkedCount: 1, fallbackCount: 1 }), {
    tone: "orange",
    message: "1 项缓存回退",
  });
  const failure = buildRefreshFeedback({
    ...result,
    checkedCount: 3,
    notModifiedCount: 1,
    fallbackCount: 1,
    errorCount: 1,
    reloadError: "https://alice:password@example.com/p.list?token=private",
  });
  assert.deepEqual(failure, {
    tone: "red",
    message: "1 项无变更（304），1 项缓存回退，1 项更新失败 · 热重载失败：example.com/p.list",
  });
});
