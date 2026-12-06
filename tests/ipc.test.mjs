import assert from "node:assert/strict";
import test from "node:test";
import { emit } from "@tauri-apps/api/event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { surgeBridge } from "../src/lib/bridge.ts";

test("Phase 2B invokes Tauri with the registered names and camelCase arguments", async (t) => {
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
  const cases = [
    [() => surgeBridge.setMitmEnabled(true), "set_mitm_enabled", { enabled: true }, status],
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
  ];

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
});
