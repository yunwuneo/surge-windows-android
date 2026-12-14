import { useEffect, useSyncExternalStore } from "react";
import type { PendingTrialState } from "../types/server";

interface TrialAnchor {
  localDeadlineMs: number;
  lastServerRemainingSecs: number;
  totalSecs: number;
}

const anchors = new Map<string, TrialAnchor>();
const listeners = new Set<() => void>();
let activeConsumers = 0;
let tickNowMs = Date.now();
let ticker: number | null = null;

function emit() {
  listeners.forEach((fn) => fn());
}

function ensureTicker() {
  if (ticker !== null || activeConsumers <= 0) return;
  tickNowMs = Date.now();
  ticker = window.setInterval(() => {
    tickNowMs = Date.now();
    emit();
  }, 500);
}

function stopTickerIfIdle() {
  if (ticker !== null && activeConsumers <= 0) {
    window.clearInterval(ticker);
    ticker = null;
  }
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): number {
  return tickNowMs;
}

function upsertAnchor(trial: PendingTrialState) {
  const now = Date.now();
  const remaining = Math.max(0, trial.remainingSecs);
  const totalSecs = Math.max(1, trial.totalSecs || 60);
  const existing = anchors.get(trial.trialId);

  if (!existing) {
    anchors.set(trial.trialId, {
      localDeadlineMs: now + remaining * 1000,
      lastServerRemainingSecs: remaining,
      totalSecs,
    });
    // Keep map bounded to recent trials
    if (anchors.size > 16) {
      const oldestKey = anchors.keys().next().value;
      if (oldestKey && oldestKey !== trial.trialId) anchors.delete(oldestKey);
    }
    tickNowMs = now;
    emit();
    return;
  }

  if (remaining !== existing.lastServerRemainingSecs) {
    const currentEstimated = Math.max(0, (existing.localDeadlineMs - now) / 1000);
    if (remaining < existing.lastServerRemainingSecs || Math.abs(remaining - currentEstimated) > 2) {
      anchors.set(trial.trialId, {
        localDeadlineMs: now + remaining * 1000,
        lastServerRemainingSecs: remaining,
        totalSecs,
      });
      tickNowMs = now;
      emit();
    } else {
      existing.lastServerRemainingSecs = remaining;
      existing.totalSecs = totalSecs;
    }
  }
}

/**
 * Shared real-time countdown hook for a PendingTrialState.
 * Anchors against server remainingSecs (immune to client/server clock skew) and ticks
 * synchronously across GlobalStatusStack, LayeredHealthCard, Sidebar, MobileNav, and OverviewView.
 */
export function useTrialRemainingSecs(trial: PendingTrialState | null | undefined): number | null {
  const trialId = trial?.trialId ?? null;
  const serverRemaining = trial?.remainingSecs ?? null;
  const totalSecs = trial?.totalSecs ?? null;

  useEffect(() => {
    if (!trial) return;
    upsertAnchor(trial);
  }, [trialId, serverRemaining, totalSecs]);

  useEffect(() => {
    if (!trialId) return;
    activeConsumers += 1;
    ensureTicker();
    return () => {
      activeConsumers = Math.max(0, activeConsumers - 1);
      stopTickerIfIdle();
    };
  }, [trialId]);

  const now = useSyncExternalStore(subscribe, getSnapshot, getSnapshot);

  if (!trial) return null;
  const entry = anchors.get(trial.trialId);
  if (entry) {
    return Math.max(0, Math.ceil((entry.localDeadlineMs - now) / 1000));
  }
  return Math.max(0, Math.ceil(trial.remainingSecs));
}
