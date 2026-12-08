export interface DashboardLayoutPrefs {
  showKpi: boolean;
  showThroughputChart: boolean;
  showPolicyStrip: boolean;
  showProcessTable: boolean;
  showDiagnostics: boolean;
  showPolicyBreakdown: boolean;
  density: "comfortable" | "compact";
}

const STORAGE_KEY = "surge.dashboard.layout";

export const DEFAULT_DASHBOARD_LAYOUT: DashboardLayoutPrefs = {
  showKpi: true,
  showThroughputChart: true,
  showPolicyStrip: true,
  showProcessTable: true,
  showDiagnostics: true,
  showPolicyBreakdown: true,
  density: "comfortable",
};

export function loadDashboardLayout(): DashboardLayoutPrefs {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "null");
    if (!value || typeof value !== "object") return DEFAULT_DASHBOARD_LAYOUT;
    return {
      showKpi: value.showKpi !== false,
      showThroughputChart: value.showThroughputChart !== false,
      showPolicyStrip: value.showPolicyStrip !== false,
      showProcessTable: value.showProcessTable !== false,
      showDiagnostics: value.showDiagnostics !== false,
      showPolicyBreakdown: value.showPolicyBreakdown !== false,
      density: value.density === "compact" ? "compact" : "comfortable",
    };
  } catch {
    return DEFAULT_DASHBOARD_LAYOUT;
  }
}

export function saveDashboardLayout(value: DashboardLayoutPrefs) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(value));
  } catch { /* Layout stays available in the current session. */ }
}
