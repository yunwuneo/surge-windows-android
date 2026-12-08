import { useCallback, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { isTauriRuntime } from "./bridge";

export type ThemePreference = "system" | "light" | "dark";

const STORAGE_KEY = "surge.theme";

export function readTheme(): ThemePreference {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === "light" || v === "dark") return v;
  } catch {
    // storage unavailable
  }
  return "system";
}

/** Sets `data-theme` on <html> (removed for "system") and persists the choice. */
export function applyTheme(pref: ThemePreference): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  if (pref === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", pref);
  try {
    if (pref === "system") localStorage.removeItem(STORAGE_KEY);
    else localStorage.setItem(STORAGE_KEY, pref);
  } catch {
    // storage unavailable
  }
  if (isTauriRuntime()) {
    void Promise.resolve().then(() => getCurrentWindow().setTheme(pref === "system" ? null : pref)).catch(() => {});
  }
}

export function useTheme(): [ThemePreference, (pref: ThemePreference) => void] {
  const [pref, setPref] = useState<ThemePreference>(readTheme);
  const update = useCallback((next: ThemePreference) => {
    applyTheme(next);
    setPref(next);
  }, []);
  return [pref, update];
}
