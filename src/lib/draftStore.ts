import { useSyncExternalStore } from "react";

export interface DraftRecord {
  key: "profile" | "settings" | "gateway" | "explicitProxy" | "serverPrefs";
  label: string;
  filename?: string;
  content?: string;
  baseRevision?: number;
  updatedAt: number;
}

const drafts = new Map<DraftRecord["key"], DraftRecord>();
const listeners = new Set<() => void>();
let cachedSnapshot: DraftRecord[] = [];

function emit() {
  cachedSnapshot = Array.from(drafts.values());
  listeners.forEach((listener) => listener());
}

export const draftStore = {
  set(record: Omit<DraftRecord, "updatedAt">) {
    drafts.set(record.key, { ...record, updatedAt: Date.now() });
    emit();
  },

  clear(key: DraftRecord["key"]) {
    if (drafts.delete(key)) emit();
  },

  get(key: DraftRecord["key"]): DraftRecord | undefined {
    return drafts.get(key);
  },

  getAll(): DraftRecord[] {
    return cachedSnapshot;
  },

  hasAny(): boolean {
    return drafts.size > 0;
  },

  subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
};

export function useDrafts(): DraftRecord[] {
  return useSyncExternalStore(draftStore.subscribe, draftStore.getAll, draftStore.getAll);
}
