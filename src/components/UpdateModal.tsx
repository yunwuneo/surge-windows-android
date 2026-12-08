import { useCallback, useEffect, useRef, useState } from "react";
import { ArrowUpRight, Download, X } from "lucide-react";
import { formatBytes } from "../lib/format";
import { isTauriRuntime, surgeBridge, UPDATE_PORTAL_URL } from "../lib/bridge";
import type { AppUpdateCheckResult, AppUpdateDownloadProgress, DownloadedUpdateInfo } from "../types/surge";
import { Banner, Button } from "./ui";

interface UpdateModalProps {
  currentVersion: string | null;
  onClose: () => void;
  checkForUpdates?: () => Promise<AppUpdateCheckResult>;
  onChecked?: (result: AppUpdateCheckResult) => void;
}

function errorMessage(error: unknown): string {
  if (typeof error === "object" && error !== null && "message" in error && typeof error.message === "string") {
    return error.message;
  }
  return String(error);
}

export function UpdateModal({ currentVersion, onClose, checkForUpdates = surgeBridge.checkAppUpdate, onChecked }: UpdateModalProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const pressedBackdrop = useRef(false);
  const firstCheckStarted = useRef(false);
  const mountedRef = useRef(false);
  const inFlightRef = useRef(false);
  const unlistenRef = useRef<(() => void) | null>(null);
  const cancelRequestRef = useRef<Promise<void> | null>(null);
  const [busy, setBusy] = useState<"check" | "download" | "install" | null>("check");
  const [result, setResult] = useState<AppUpdateCheckResult | null>(null);
  const [progress, setProgress] = useState<AppUpdateDownloadProgress | null>(null);
  const [installer, setInstaller] = useState<DownloadedUpdateInfo | null>(null);
  const [installStarted, setInstallStarted] = useState(false);
  const [installFailed, setInstallFailed] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [downloadCancelled, setDownloadCancelled] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const canClose = busy !== "download" && busy !== "install";

  const stopListening = useCallback(async () => {
    const unlisten = unlistenRef.current;
    unlistenRef.current = null;
    await unlisten?.();
  }, []);

  const check = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setBusy("check");
    setError(null);
    setResult(null);
    setInstaller(null);
    setInstallStarted(false);
    setInstallFailed(false);
    setDownloadCancelled(false);
    try {
      const update = await checkForUpdates();
      if (mountedRef.current) {
        setResult(update);
        onChecked?.(update);
      }
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      inFlightRef.current = false;
      setBusy(null);
    }
  }, [checkForUpdates, onChecked]);

  useEffect(() => {
    const modal = dialog.current;
    mountedRef.current = true;
    if (modal && !modal.open) modal.showModal();
    if (!firstCheckStarted.current) {
      firstCheckStarted.current = true;
      void check();
    }
    return () => {
      mountedRef.current = false;
      void stopListening().catch(() => {});
      modal?.close();
    };
  }, [check, stopListening]);

  async function download() {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setBusy("download");
    setError(null);
    setProgress(null);
    setInstaller(null);
    setInstallStarted(false);
    setInstallFailed(false);
    setDownloadCancelled(false);
    try {
      const unlisten = await surgeBridge.subscribeToUpdateDownload(setProgress);
      if (!mountedRef.current) {
        await unlisten();
        return;
      }
      unlistenRef.current = unlisten;
      const downloaded = await surgeBridge.downloadAppUpdate();
      setInstaller(downloaded);
      setDownloadCancelled(downloaded === null);
    } catch (error) {
      setError(errorMessage(error));
    } finally {
      await stopListening().catch(() => {});
      await cancelRequestRef.current;
      cancelRequestRef.current = null;
      setCancelling(false);
      inFlightRef.current = false;
      setBusy(null);
    }
  }

  function cancelDownload() {
    if (!progress || cancelRequestRef.current) return;
    setCancelling(true);
    cancelRequestRef.current = surgeBridge.cancelAppUpdateDownload().catch((error) => {
      cancelRequestRef.current = null;
      setCancelling(false);
      setError(errorMessage(error));
    });
  }

  async function install(filePath: string) {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setBusy("install");
    setError(null);
    setInstallFailed(false);
    try {
      await surgeBridge.installDownloadedUpdate(filePath);
      setInstallStarted(true);
    } catch (error) {
      setInstallFailed(true);
      if (typeof error === "object" && error !== null && "installerInvalid" in error && error.installerInvalid === true) {
        setInstaller(null);
        setInstallStarted(false);
      }
      setError(errorMessage(error));
    } finally {
      inFlightRef.current = false;
      setBusy(null);
    }
  }

  const percent = progress?.percent != null && Number.isFinite(progress.percent)
    ? Math.max(0, Math.min(100, progress.percent))
    : null;
  const tokenError = result?.tokenConfigured === false ? "当前构建未注入 TEAM_UPDATE_TOKEN。可通过更新门户手动下载。" : null;
  const displayError = error ?? tokenError;

  function dismiss() {
    if (!canClose) return;
    dialog.current?.close();
    onClose();
  }

  return (
    <dialog
      ref={dialog}
      aria-labelledby="update-title"
      className="fixed inset-0 m-auto max-h-[calc(100%-2rem)] w-[min(32rem,calc(100%-2rem))] overflow-auto rounded-panel border border-outline-strong bg-panel-solid text-primary shadow-overlay"
      onCancel={(event) => {
        event.preventDefault();
        dismiss();
      }}
      onPointerDown={(event) => {
        const { left, top, right, bottom } = event.currentTarget.getBoundingClientRect();
        pressedBackdrop.current = event.target === dialog.current &&
          (event.clientX < left || event.clientX >= right || event.clientY < top || event.clientY >= bottom);
      }}
      onClick={(event) => {
        if (pressedBackdrop.current && event.target === dialog.current) dismiss();
      }}
    >
      <header className="flex items-center justify-between gap-4 border-b border-separator px-5 py-3">
        <h2 id="update-title" className="text-body font-semibold">软件更新</h2>
        <Button variant="plain" square aria-label="关闭软件更新" disabled={!canClose} onClick={dismiss} className="disabled:opacity-40">
          <X className="size-4" />
        </Button>
      </header>

      <div className="space-y-4 px-5 py-4">
        <dl className="grid grid-cols-3 gap-3 rounded-lg border border-outline bg-surface p-3 text-xs">
          <div className="min-w-0">
            <dt className="text-secondary">当前版本</dt>
            <dd className="mt-1 font-mono font-medium break-all tabular-nums">{result?.currentVersion ?? currentVersion ?? "—"}</dd>
          </div>
          <div className="min-w-0">
            <dt className="text-secondary">最新版本</dt>
            <dd className="mt-1 font-mono font-medium break-all tabular-nums">
              {result?.latestVersion ?? (result?.updateAvailable ? "未提供版本号" : "—")}
            </dd>
          </div>
          <div>
            <dt className="text-secondary">更新渠道</dt>
            <dd className="mt-1 font-medium">{result?.channel ?? "beta"}</dd>
          </div>
        </dl>

        {displayError && <Banner><span role="alert">{displayError}</span></Banner>}
        {downloadCancelled && <p role="status" className="text-xs text-secondary">已取消下载。</p>}
        {busy === "check" && <p role="status" className="text-xs text-secondary">正在检查更新…</p>}
        {result?.tokenConfigured && !result.updateAvailable && (
          <p role="status" className="text-xs text-secondary">当前没有可用更新。</p>
        )}
        {result?.updateAvailable && result.critical && <Banner tone="orange">此版本包含重要更新。</Banner>}
        {result?.updateAvailable && result.changelog && (
          <section aria-labelledby="update-notes-title">
            <h3 id="update-notes-title" className="mb-1.5 text-xs font-semibold">更新日志</h3>
            <div className="max-h-48 overflow-auto rounded-lg border border-separator bg-surface px-3 py-2.5 text-xs leading-relaxed whitespace-pre-wrap wrap-anywhere select-text" tabIndex={0}>
              {result.changelog}
            </div>
          </section>
        )}
        {busy === "download" && (
          <div>
            <div className="flex justify-between gap-3 text-xs text-secondary">
              <span>{percent === null ? "正在下载…" : <>正在下载 <span className="font-mono tabular-nums">{Math.floor(percent)}%</span></>}</span>
              {progress && (
                <span className="font-mono tabular-nums">
                  {formatBytes(progress.downloadedBytes)}
                  {progress.totalBytes !== null && ` / ${formatBytes(progress.totalBytes)}`}
                </span>
              )}
            </div>
            <div
              role="progressbar"
              aria-label="安装包下载进度"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={percent ?? undefined}
              className="mt-1.5 h-2 overflow-hidden rounded-full bg-seg-track forced-colors:border"
            >
              {percent === null
                ? <div className="progress-stripes h-full" />
                : <div className="h-full rounded-full bg-accent transition-[width] duration-200 forced-colors:bg-[Highlight] forced-colors:[forced-color-adjust:none]" style={{ width: `${percent}%` }} />}
            </div>
          </div>
        )}
        {installer && (
          <div className="space-y-2 rounded-lg bg-control p-3 text-xs">
            <p role="status">
              {installStarted ? "安装向导已启动" : "安装包已下载"} · <span className="font-mono tabular-nums">{formatBytes(installer.sizeBytes)}</span>
            </p>
            {installer.verifiedIntegrity === true && <p role="status">已通过完整性校验</p>}
            {installer.verifiedIntegrity === false && (
              <Banner tone="orange"><span role="alert">未获得服务端校验值，请在安装前核对下方 SHA-256 指纹。</span></Banner>
            )}
            <div>
              <div className="text-secondary">SHA-256 指纹</div>
              <div className="mt-1 font-mono break-all tabular-nums select-text">{installer.sha256}</div>
            </div>
          </div>
        )}
      </div>

      <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-separator px-5 py-3">
        <a
          href={result?.portalUrl ?? UPDATE_PORTAL_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 rounded-sm text-xs text-accent-fg hover:underline"
          onClick={(event) => {
            if (!isTauriRuntime()) return;
            event.preventDefault();
            void surgeBridge.openUpdatePortal().catch((error) => setError(errorMessage(error)));
          }}
        >
          更新门户 <ArrowUpRight className="size-3" aria-hidden="true" />
        </a>
        <div className="flex flex-wrap items-center gap-2">
          {busy === "download" && (
            <Button onClick={cancelDownload} disabled={!progress || cancelling}>
              {cancelling ? "正在取消…" : "取消下载"}
            </Button>
          )}
          {(installFailed || (!installer && error)) && busy !== "download" && (
            <Button onClick={() => void check()} disabled={busy !== null}>重新检查</Button>
          )}
          {(!installer || installFailed) && result?.updateAvailable && busy !== "download" && (
            <Button variant={installer ? "secondary" : "primary"} icon={<Download className="size-3" />} onClick={() => void download()} disabled={busy !== null} className="disabled:opacity-50">
              {installFailed || error || downloadCancelled ? "重新下载" : "下载更新"}
            </Button>
          )}
          {installer && (
            <Button variant="primary" onClick={() => void install(installer.filePath)} disabled={busy !== null} className="disabled:opacity-50">
              {installStarted ? "再次打开安装器" : "立即安装"}
            </Button>
          )}
        </div>
      </footer>
    </dialog>
  );
}
