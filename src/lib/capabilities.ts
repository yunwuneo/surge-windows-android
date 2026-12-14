import { createContext, createElement, useContext, type ReactNode } from "react";
import type { PlatformCapabilities, PlatformFeatureFlags, PlatformKind, RuntimeCapabilities } from "../types/server";

export type { PlatformCapabilities, PlatformFeatureFlags, PlatformKind, RuntimeCapabilities };

export const DESKTOP_CAPABILITIES: PlatformCapabilities = {
  platform: "windows",
  version: "",
  features: {
    systemProxy: true,
    localTun: true,
    lanExplicitProxy: false,
    lanGateway: false,
    mitm: true,
    mitmCaSystemTrust: true,
    quickjsScripts: true,
    kernelAutoInstall: true,
    appSelfUpdate: true,
    openDataDir: true,
    relaunchAsAdmin: true,
    demoMode: true,
  },
  gatewayHostReady: false,
  localTunCapable: true,
  hostname: null,
};

export const DEFAULT_LINUX_CAPABILITIES: PlatformCapabilities = {
  platform: "linux-server",
  version: "",
  features: {
    systemProxy: false,
    localTun: true,
    lanExplicitProxy: true,
    lanGateway: true,
    mitm: true,
    mitmCaSystemTrust: false,
    quickjsScripts: true,
    kernelAutoInstall: false,
    appSelfUpdate: false,
    openDataDir: false,
    relaunchAsAdmin: false,
    demoMode: false,
  },
  gatewayHostReady: false,
  localTunCapable: false,
  hostname: null,
};

const CapabilitiesContext = createContext<PlatformCapabilities>(DESKTOP_CAPABILITIES);

export function CapabilitiesProvider({
  value,
  children,
}: {
  value: PlatformCapabilities;
  children: ReactNode;
}) {
  return createElement(CapabilitiesContext.Provider, { value }, children);
}

export function useCapabilities(): PlatformCapabilities {
  return useContext(CapabilitiesContext);
}

export function isLinuxServerCapabilities(caps: PlatformCapabilities): boolean {
  return caps.platform === "linux-server";
}

export const LINUX_SETTINGS_SECTIONS = [
  { value: "gateway", label: "网关与流量入口" },
  { value: "onboarding", label: "接入与离线恢复" },
  { value: "security", label: "安全与账号" },
  { value: "system", label: "诊断、备份与外观" },
] as const;

export type LinuxSettingsSection = (typeof LINUX_SETTINGS_SECTIONS)[number]["value"];
