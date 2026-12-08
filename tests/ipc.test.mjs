import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { emit } from "@tauri-apps/api/event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { surgeBridge } from "../src/lib/bridge.ts";

test("desktop bridge uses the registered command names, arguments and events", async (t) => {
  const previousWindow = globalThis.window;
  globalThis.window = { crypto: globalThis.crypto };
  t.after(() => {
    clearMocks();
    if (previousWindow === undefined) delete globalThis.window;
    else globalThis.window = previousWindow;
  });

  const ca = { exists: false, trustStatus: "missing" };
  const status = { mitm: { ca, enabled: true } };
  const logs = { revision: 2, entries: [], errorCount: 0 };
  const update = { currentVersion: "0.1.0", channel: "beta", updateAvailable: true };
  const installer = { filePath: "fixture.exe", packageKind: "exe", verifiedIntegrity: true };
  const prefs = {
    closeToTray: true,
    startMinimized: false,
    autoStartEngine: true,
    launchAtLogin: false,
    autoCheckUpdates: true,
    autoEnableSystemProxy: false,
    autoSyncOnStartup: false,
  };
  const profile = { name: "fixture.conf", profileRevision: 2 };
  const kernel = { installed: true, version: "fixture" };
  const telemetry = {
    requests: [{ id: "r1", sourceIp: "127.0.0.1", sourcePort: 53119, inboundType: "mixed",
      dnsMode: "normal", kernelRule: "DomainSuffix", kernelRulePayload: "example.com",
      http: { requestBodySize: 3, hasCapturedRequestBody: true, timingTtfbMs: 38 } }],
  };
  const resources = { revision: 2, syncing: false, items: [] };
  const refresh = { snapshot: resources, reloaded: true };
  const body = { requestId: "r1", phase: "request", contentType: "text/plain", contentEncoding: null,
    totalBytes: 3, capturedBytes: 3, truncated: false, isBinary: false, textPreview: "abc", bytesBase64: "YWJj" };
  const appliedModule = {
    id: "fixture",
    name: "Fixture",
    desc: "Test module",
    category: null,
    enabled: true,
    args: {},
    defaultArguments: { mode: "rule" },
    argumentsDesc: null,
    installedAt: "2026-12-07T00:00:00Z",
    source: "fixture.sgmodule",
  };
  const url = "https://example.com/fixture.conf";
  const cases = [
    [() => surgeBridge.getAppVersion(), "plugin:app|version", {}, "0.1.0"],
    [() => surgeBridge.checkAppUpdate(), "check_app_update", {}, update],
    [() => surgeBridge.downloadAppUpdate(), "download_app_update", {}, installer],
    [() => surgeBridge.cancelAppUpdateDownload(), "cancel_app_update_download", {}, null],
    [() => surgeBridge.downloadAppUpdate(), "download_app_update", {}, null],
    [() => surgeBridge.installDownloadedUpdate(installer.filePath), "install_downloaded_update", { filePath: "fixture.exe" }, null],
    [() => surgeBridge.openUpdatePortal(), "open_update_portal", {}, null],
    [() => surgeBridge.getRuntimeStatus(), "get_runtime_status", {}, status],
    [() => surgeBridge.setMitmEnabled(true), "set_mitm_enabled", { enabled: true }, status],
    [() => surgeBridge.setHttpCaptureEnabled(true), "set_http_capture_enabled", { enabled: true }, { ...status, httpCaptureEnabled: true }],
    [() => surgeBridge.setHttpCaptureEnabled(false), "set_http_capture_enabled", { enabled: false }, { ...status, httpCaptureEnabled: false }],
    [() => surgeBridge.getRequestBody("r1", "request"), "get_request_body", { requestId: "r1", phase: "request" }, body],
    [() => surgeBridge.getRequestBody("r1", "response"), "get_request_body", { requestId: "r1", phase: "response" }, null],
    [() => surgeBridge.addMitmHostname("example.com"), "add_mitm_hostname", { hostname: "example.com" }, profile],
    [() => surgeBridge.openDataDir(), "open_data_dir", {}, "C:/Surge/data"],
    [() => surgeBridge.getMitmCaStatus(), "get_mitm_ca_status", {}, ca],
    [() => surgeBridge.generateMitmCa(true), "generate_mitm_ca", { forceReset: true }, ca],
    [() => surgeBridge.generateMitmCa(), "generate_mitm_ca", {}, ca],
    [() => surgeBridge.installMitmCaTrust(), "install_mitm_ca_trust", {}, ca],
    [() => surgeBridge.uninstallMitmCaTrust(), "uninstall_mitm_ca_trust", {}, ca],
    [() => surgeBridge.exportMitmCaPem("fixture.pem"), "export_mitm_ca_pem", { destinationPath: "fixture.pem" }, { path: "fixture.pem" }],
    [() => surgeBridge.exportMitmCaPem(), "export_mitm_ca_pem", {}, { path: "default.pem" }],
    [() => surgeBridge.getScriptLogs("fixture"), "get_script_logs", { scriptName: "fixture" }, logs],
    [() => surgeBridge.getScriptLogs(), "get_script_logs", {}, logs],
    [() => surgeBridge.clearScriptLogs(), "clear_script_logs", {}, null, undefined],
    [() => surgeBridge.listPersistentStoreEntries(), "list_persistent_store_entries", {}, []],
    [() => surgeBridge.deletePersistentStoreKey("fixture"), "delete_persistent_store_key", { key: "fixture" }, false],
    [() => surgeBridge.clearPersistentStore(), "clear_persistent_store", {}, null, undefined],
    [() => surgeBridge.revealRequestHeader("r1", "response", 4), "reveal_request_header", { requestId: "r1", phase: "response", headerIndex: 4 }, { name: "set-cookie", value: "fixture=1" }],
    [() => surgeBridge.revealRequestHeader("missing", "request", 0), "reveal_request_header", { requestId: "missing", phase: "request", headerIndex: 0 }, null],
    [() => surgeBridge.getExternalResourcesStatus(), "get_external_resources_status", {}, resources],
    [() => surgeBridge.refreshAllExternalResources(true), "refresh_all_external_resources", { force: true }, refresh],
    [() => surgeBridge.refreshExternalResourcesByKind(["script"], false), "refresh_external_resources_by_kind", { kinds: ["script"], force: false }, refresh],
    [() => surgeBridge.refreshExternalResource("fixture", true), "refresh_external_resource", { resourceId: "fixture", force: true }, refresh],
    [() => surgeBridge.getTelemetrySnapshot(), "get_telemetry_snapshot", {}, telemetry],
    [() => surgeBridge.clearRecentRequests(), "clear_recent_requests", {}, null],
    [() => surgeBridge.closeActiveConnection("r1"), "close_active_connection", { connId: "r1" }, null],
    [() => surgeBridge.getProfileSummary(), "get_profile_summary", {}, profile],
    [() => surgeBridge.listProfiles(), "list_profiles", {}, ["fixture.conf"]],
    [() => surgeBridge.saveProfile("fixture.conf", "[Rule]"), "save_profile", { profileName: "fixture.conf", rawContent: "[Rule]" }, profile],
    [() => surgeBridge.switchProfile("fixture.conf"), "switch_profile", { profileName: "fixture.conf" }, profile],
    [() => surgeBridge.applySgmodule("#!name=fixture", { mode: "rule" }), "apply_sgmodule", { moduleText: "#!name=fixture", args: { mode: "rule" } }, profile],
    [() => surgeBridge.startEngine(), "start_engine", {}, status],
    [() => surgeBridge.stopEngine(), "stop_engine", {}, status],
    [() => surgeBridge.restartEngine(), "restart_engine", {}, status],
    [() => surgeBridge.setSystemProxy(true), "set_system_proxy", { enabled: true }, status],
    [() => surgeBridge.setTunMode(false), "set_tun_mode", { enabled: false }, status],
    [() => surgeBridge.setOutboundMode("rule"), "set_outbound_mode", { mode: "rule" }, status],
    [() => surgeBridge.setDemoMode(true), "set_demo_mode", { enabled: true }, status],
    [() => surgeBridge.selectPolicyGroup("Proxy", "DIRECT"), "select_policy_group", { groupName: "Proxy", policyName: "DIRECT" }, status],
    [() => surgeBridge.testGroupLatencies("Proxy"), "test_group_latencies", { groupName: "Proxy" }, { DIRECT: 11 }],
    [() => surgeBridge.installSingboxKernel(), "install_singbox_kernel", {}, kernel],
    [() => surgeBridge.clearLastError(), "clear_last_error", {}, { ...status, lastError: null }],
    [() => surgeBridge.getDesktopPreferences(), "get_desktop_preferences", {}, prefs],
    [() => surgeBridge.updateDesktopPreferences({ ...prefs, launchAtLogin: true }), "update_desktop_preferences", { prefs: { ...prefs, launchAtLogin: true } }, { ...prefs, launchAtLogin: true }],
    [() => surgeBridge.relaunchAsAdmin(), "relaunch_as_admin", {}, null],
    [() => surgeBridge.deleteProfile("fixture.conf"), "delete_profile", { profileName: "fixture.conf" }, ["default.conf"]],
    [() => surgeBridge.importProfileFromUrl(url), "import_profile_from_url", { url, profileName: null }, profile],
    [() => surgeBridge.importProfileFromUrl(url, "fixture.conf"), "import_profile_from_url", { url, profileName: "fixture.conf" }, profile],
    [() => surgeBridge.updateManagedProfile(), "update_managed_profile", {}, profile],
    [() => surgeBridge.listAppliedModules(), "list_applied_modules", {}, [appliedModule]],
    [() => surgeBridge.toggleAppliedModule("fixture", false), "toggle_applied_module", { moduleId: "fixture", enabled: false }, profile],
    [() => surgeBridge.removeAppliedModule("fixture"), "remove_applied_module", { moduleId: "fixture" }, profile],
    [() => surgeBridge.evaluateRuleTrace({ urlOrHost: "example.com", packageName: "com.example" }), "evaluate_rule_trace", { input: { urlOrHost: "example.com", packageName: "com.example" } }, { finalLeafPolicy: "DIRECT" }],
  ];

  const source = readFileSync(new URL("../src-tauri/src/lib.rs", import.meta.url), "utf8");
  const registry = /generate_handler!\[([\s\S]*?)\]/.exec(source)[1];
  const registered = registry.split(",").map((name) => name.trim().split("::").at(-1)).filter(Boolean);
  const exercised = [...new Set(cases.map(([, command]) => command).filter((command) => !command.startsWith("plugin:")))];
  assert.equal(registered.length, 55);
  assert.deepEqual(exercised.sort(), registered.sort());

  let position = 0;
  mockIPC((command, args) => {
    const [, expectedCommand, expectedArgs, wireResult] = cases[position++];
    assert.equal(command, expectedCommand);
    assert.deepEqual(JSON.parse(JSON.stringify(args)), expectedArgs);
    return wireResult;
  }, { shouldMockEvents: true });

  for (const [call, , , wireResult, ...expected] of cases) {
    assert.deepEqual(await call(), expected.length ? expected[0] : wireResult);
  }
  assert.equal(position, cases.length);

  const event = { type: "scriptLogsUpdated", revision: 2, errorCount: 0 };
  const received = [];
  const unlisten = await surgeBridge.subscribeRuntimeEvents((payload) => received.push(payload));
  await emit("surge://runtime-event", event);
  await unlisten();
  assert.deepEqual(received, [event]);

  const progress = { downloadedBytes: 12, totalBytes: 24, percent: 50 };
  const progressEvents = [];
  const unlistenProgress = await surgeBridge.subscribeToUpdateDownload((payload) => progressEvents.push(payload));
  await emit("surge://update-download-progress", progress);
  await unlistenProgress();
  await emit("surge://update-download-progress", { ...progress, percent: 100 });
  assert.deepEqual(progressEvents, [progress]);
});

test("browser preview uses safe fallbacks and friendly desktop-only errors", async () => {
  const prefs = await surgeBridge.getDesktopPreferences();
  assert.equal(prefs.closeToTray, true);
  assert.equal(prefs.autoEnableSystemProxy, false);
  assert.equal(prefs.autoSyncOnStartup, false);
  const changed = { ...prefs, closeToTray: false };
  assert.deepEqual(await surgeBridge.updateDesktopPreferences(changed), changed);
  assert.deepEqual(await surgeBridge.getDesktopPreferences(), changed);
  await surgeBridge.updateDesktopPreferences(prefs);
  assert.equal((await surgeBridge.clearLastError()).lastError, null);
  assert.deepEqual(await surgeBridge.listAppliedModules(), []);
  assert.equal((await surgeBridge.getRuntimeStatus()).httpCaptureEnabled, false);
  assert.equal((await surgeBridge.setHttpCaptureEnabled(true)).httpCaptureEnabled, true);
  assert.equal(await surgeBridge.getRequestBody("r1", "request"), null);
  await surgeBridge.setHttpCaptureEnabled(false);

  const desktopOnly = /Windows 桌面应用/;
  for (const call of [
    () => surgeBridge.startEngine(),
    () => surgeBridge.stopEngine(),
    () => surgeBridge.restartEngine(),
    () => surgeBridge.installSingboxKernel(),
    () => surgeBridge.setSystemProxy(true),
    () => surgeBridge.setTunMode(true),
    () => surgeBridge.selectPolicyGroup("Proxy", "DIRECT"),
    () => surgeBridge.testGroupLatencies("Proxy"),
    () => surgeBridge.evaluateRuleTrace({ urlOrHost: "example.com" }),
    () => surgeBridge.applySgmodule("", {}),
    () => surgeBridge.saveProfile("fixture.conf", ""),
    () => surgeBridge.switchProfile("fixture.conf"),
    () => surgeBridge.relaunchAsAdmin(),
    () => surgeBridge.addMitmHostname("example.com"),
    () => surgeBridge.openDataDir(),
    () => surgeBridge.deleteProfile("fixture.conf"),
    () => surgeBridge.importProfileFromUrl("https://example.com/fixture.conf"),
    () => surgeBridge.updateManagedProfile(),
    () => surgeBridge.toggleAppliedModule("fixture", false),
    () => surgeBridge.removeAppliedModule("fixture"),
  ]) {
    await assert.rejects(call, desktopOnly);
  }
  assert.equal((await surgeBridge.setOutboundMode("direct")).outboundMode, "direct");
  await surgeBridge.setOutboundMode("rule");
  assert.equal((await surgeBridge.setDemoMode(true)).demoMode, true);
  await surgeBridge.setDemoMode(false);
});

test("update commands are available only in the desktop runtime", async () => {
  assert.equal(await surgeBridge.getAppVersion(), null);
  const desktopOnly = /Windows 桌面应用/;
  await assert.rejects(surgeBridge.checkAppUpdate(), desktopOnly);
  await assert.rejects(surgeBridge.downloadAppUpdate(), desktopOnly);
  await assert.rejects(surgeBridge.cancelAppUpdateDownload(), desktopOnly);
  await assert.rejects(surgeBridge.installDownloadedUpdate("fixture.exe"), desktopOnly);
  await assert.rejects(surgeBridge.openUpdatePortal(), desktopOnly);
});
