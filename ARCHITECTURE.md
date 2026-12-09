# Surge-Windows / Cross-Platform Architecture Blueprint

Windows and Android share a Rust control plane for Surge profiles, rule tracing, telemetry and HTTPS tooling, with the open-source `sing-box` data plane.

---

## 1. Layered Architecture

```mermaid
flowchart TB
    subgraph UI["Presentation Layer"]
        WinUI["Windows Desktop (Tauri v2 + React + System Tray)"]
        AndUI["Android app (Jetpack Compose)"]
        AndCore["Android surge-core (VpnService + libbox adapter)"]
    end

    subgraph Core["Rust Shared Control Plane (Workspace Crates)"]
        Conf["crates/surge-conf\n• Surge .conf & .sgmodule AST Parser\n• %APPEND% / %INSERT% / #!arguments Merger\n• In-Memory Rule Evaluator & Exact Line Tracer"]
        Engine["crates/surge-engine\n• SingBox 1.12+ JSON Compiler\n• Clash API WS Telemetry & Ring Buffer\n• Rule Trace Enricher & Policy Controller\n• PlatformNetworkHooks Trait"]
        MITM["crates/surge-mitm\n• Dynamic CA + rustls Per-Host MITM\n• URL / Header Rewrite & Map Local\n• rquickjs ($request / $response / $httpClient)"]
        FFI["crates/surge-uniffi (Android controller and callbacks)"]
    end

    subgraph DataPlane["Open-Source Data Plane"]
        SingBox["sing-box (v1.12+ Core)\n• Mixed HTTP/SOCKS5 Inbound\n• WinTun (Windows) / VpnService FD (Android)\n• Outbounds: SS / Trojan / VMess / VLESS / Hysteria2 / TUIC / AnyTLS\n• Process Attribution (find_process) & Protocol Sniffing"]
    end

    WinUI <-->|"Tauri IPC Commands & Events"| Engine
    AndUI -->|"Runtime state and actions"| AndCore
    AndCore <-->|"UniFFI through JNA"| FFI
    AndCore -->|"gomobile / libbox"| SingBox
    FFI --> Engine
    Engine --> Conf
    Engine -.->|"MITM Hostname Detour"| MITM
    MITM -.->|"Upstream Proxy"| SingBox
    Engine <-->|"Config Gen + Clash API WS (/connections, /traffic, /proxies)"| SingBox
```

---

## 2. Why `Rust Control Plane` + `sing-box Data Plane`?

1. **Zero Protocol Maintenance Burden**: `sing-box` handles complex transport protocols (`Shadowsocks`, `Trojan`, `VMess`, `VLESS`, `Hysteria2`, `TUIC v5`, `WireGuard`, `AnyTLS`, `ShadowTLS`), `WinTun` auto-routing, DNS DoH/UDP bootstrapping, and OS-level process path attribution.
   - The shared VLESS compiler emits outbounds for Windows sing-box 1.14.7 and Android libbox 1.12.12. It supports TLS, REALITY, Vision, WebSocket, HTTPUpgrade, gRPC and XUDP. REALITY and TLS fingerprints require a kernel built with `with_utls`. Quote comma-separated ALPN values, as in `alpn="h2,http/1.1"`.
   - The compiler normalizes `xtls-rprx-vision-udp443` to `xtls-rprx-vision`, which allows UDP/443 in sing-box. It skips nodes that require unsupported `xhttp` transport, VLESS `encryption` or `reality-mldsa65-verify` verification. It also skips nodes that require `server-cert-fingerprint-sha256`, `server-cert-verify-name`, `client-cert` or `ech-config`.
2. **True Surge Semantics Preserved in Rust**:
   - Standard `sing-box` / Clash GUIs lose the original Surge `.conf` structure and `.sgmodule` composition.
   - `surge-conf` parses original `.conf` and `.sgmodule` files into a lossless AST, tracks exact source line numbers and module origins, and evaluates rule traces locally so every live connection in the UI shows **which exact Surge rule line** matched and why.
3. **MITM, rewrite and QuickJS run in the shared control plane**.
   - When `[MITM]` / `[URL Rewrite]` / `[Script]` rules are active for specific hostnames, `SingBoxCompiler` routes matching `domain` / `domain_suffix` traffic to `surge-mitm`'s local Rust MITM listener, which performs TLS termination, executes QuickJS scripts (`$request`, `$response`, `$persistentStore`), and forwards upstream back into `sing-box` policies.

---

## 3. Cross-Platform Boundary (`Windows` & `Android`)

`crates/surge-conf` has **zero OS-specific dependencies** and compiles untouched for `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, and `aarch64-linux-android`.

`crates/surge-engine` isolates OS integration behind the `PlatformNetworkHooks` trait (`crates/surge-engine/src/platform.rs`):

| Capability | Windows (`WindowsNetworkHooks`) | Android (`AndroidPlatformHooks`) |
| :--- | :--- | :--- |
| **System Proxy** | WinInet Registry (`Internet Settings`) + live broadcast refresh | `ProxyInfo` / HTTP Proxy inside `VpnService.Builder` |
| **Enhanced Mode (TUN)** | `sing-box` `tun` inbound (`wintun`, `auto_route: true`) with admin check | Android `VpnService.establish()` -> pass `tun_fd` into `sing-box` / `libbox` |
| **Loop Prevention** | `route.auto_detect_interface: true` | `VpnService.protect(socket_fd)` and self-package exclusion |
| **Process Attribution** | `route.find_process: true` -> EXE basename & full path | Android 10+ connection UID → package name (`PACKAGE-NAME` rules) |

---

## 4. Delivered phases

- **Phase 1 (Windows client)**:
  - Surge `.conf` & `.sgmodule` parser (`[General]`, `[Proxy]`, `[Proxy Group]`, `[Rule]`, `[Host]`, `[URL Rewrite]`, `[MITM]`, `[Script]`).
  - `sing-box 1.12+` compiler (modern `dns.servers` typed schema, route `sniff` action, `find_process`, `default_domain_resolver`, Mixed + TUN inbounds).
  - Real-time Surge-style Dashboard (Tauri v2 + React): Overview throughput sparklines, Recent Requests table + Rule Trace Inspector, Policy Group switcher + URL latency testing, Interactive Rule Tester, Profile & `.sgmodule` workspace, Windows System Proxy & Tray integration, and one-click `sing-box` kernel downloader.
- **Phase 2 (HTTPS and subscriptions)**:
  - Local HTTPS MITM CA generator (`rcgen` + `rustls`), URL/Header Rewrite execution, Map Local, and QuickJS scripting engine (`rquickjs`) compatible with Surge `$request` / `$response` / `$httpClient` / `$persistentStore`.
  - Remote `RULE-SET` / `DOMAIN-SET` & `policy-path` subscription background updater with ETag caching.
- **Phase 3 (Android client)**:
  - `android/:surge-core` owns the Go bridge, the default network monitor and the VPN service. Kotlin transfers the TUN descriptor once, and libbox owns the descriptor thereafter. Native callbacks queue events or network resets asynchronously.
  - `android/:app` consumes runtime state with Compose and provides VPN authorization, the five main screens, the configuration and MITM subpages, and the Quick Settings tile.
  - The Gradle project packages Rust and libbox for arm64-v8a and x86_64. The [Android build guide](android/README.md) covers the toolchain, CA enrollment and device acceptance checks.
