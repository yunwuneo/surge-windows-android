#![cfg(target_os = "linux")]

use super::auth::{AuthManager, SessionRevocation};
use super::security::{apply_default_security_headers, json_error_response, BoxBody};
use bytes::Bytes;
use http::{header, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};

pub const MAX_SSE_PER_SESSION: usize = 4;
pub const MAX_SSE_GLOBAL: usize = 16;
pub const DEFAULT_SSE_BUFFER_CAPACITY: usize = 64;
pub const DEFAULT_SSE_HEARTBEAT_SECS: u64 = 15;
const SLOW_CONSUMER_SEND_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
pub struct SseEventRecord {
    pub id: u64,
    pub event: String,
    pub data: String,
}

impl SseEventRecord {
    pub fn to_wire_bytes(&self) -> Bytes {
        // Ensure SSE data contains no raw newlines that would break frame framing.
        let safe_data = self.data.replace(['\r', '\n'], " ");
        Bytes::from(format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            self.id, self.event, safe_data
        ))
    }
}

#[derive(Debug)]
pub enum ReplayPlan {
    Events(Vec<SseEventRecord>),
    SnapshotRequired {
        reason: &'static str,
        last_event_id: String,
    },
}

struct HubInner {
    next_id: u64,
    ring_capacity: usize,
    ring: VecDeque<SseEventRecord>,
    global_conns: usize,
    per_session_conns: HashMap<String, usize>,
}

pub struct SseHub {
    inner: Mutex<HubInner>,
    tx: broadcast::Sender<SseEventRecord>,
    heartbeat_interval: Duration,
}

pub struct SseSlotGuard {
    hub: Arc<SseHub>,
    session_hash: String,
}

impl Drop for SseSlotGuard {
    fn drop(&mut self) {
        let mut inner = self.hub.inner.lock();
        inner.global_conns = inner.global_conns.saturating_sub(1);
        if let Some(count) = inner.per_session_conns.get_mut(&self.session_hash) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.per_session_conns.remove(&self.session_hash);
            }
        }
    }
}

impl SseHub {
    pub fn new() -> Arc<Self> {
        let ring_capacity = std::env::var("SURGE_WEBD_SSE_BUFFER")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|n| n.clamp(4, 1024))
            .unwrap_or(DEFAULT_SSE_BUFFER_CAPACITY);
        let heartbeat_secs = std::env::var("SURGE_WEBD_SSE_HEARTBEAT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|n| n.clamp(1, 120))
            .unwrap_or(DEFAULT_SSE_HEARTBEAT_SECS);
        let (tx, _) = broadcast::channel(ring_capacity.max(64));
        Arc::new(Self {
            inner: Mutex::new(HubInner {
                next_id: 1,
                ring_capacity,
                ring: VecDeque::with_capacity(ring_capacity),
                global_conns: 0,
                per_session_conns: HashMap::new(),
            }),
            tx,
            heartbeat_interval: Duration::from_secs(heartbeat_secs),
        })
    }

    pub fn publish<T: Serialize>(&self, event_name: &str, payload: &T) -> u64 {
        let data = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_owned());
        self.publish_raw(event_name, data)
    }

    pub fn publish_raw(&self, event_name: &str, json_data: String) -> u64 {
        let mut inner = self.inner.lock();
        let id = inner.next_id;
        inner.next_id = inner.next_id.saturating_add(1);
        let record = SseEventRecord {
            id,
            event: event_name.to_owned(),
            data: json_data,
        };
        if inner.ring.len() >= inner.ring_capacity {
            inner.ring.pop_front();
        }
        inner.ring.push_back(record.clone());
        drop(inner);
        let _ = self.tx.send(record);
        id
    }

    pub fn active_connections(&self) -> usize {
        self.inner.lock().global_conns
    }

    pub fn try_acquire_slot(
        self: &Arc<Self>,
        session_hash: &str,
    ) -> Result<SseSlotGuard, &'static str> {
        let mut inner = self.inner.lock();
        if inner.global_conns >= MAX_SSE_GLOBAL {
            return Err("SSE 全局连接数已达上限 (16)");
        }
        let current_session = inner
            .per_session_conns
            .get(session_hash)
            .copied()
            .unwrap_or(0);
        if current_session >= MAX_SSE_PER_SESSION {
            return Err("当前会话的 SSE 连接数已达上限 (4)");
        }
        inner.global_conns += 1;
        *inner
            .per_session_conns
            .entry(session_hash.to_owned())
            .or_insert(0) += 1;
        Ok(SseSlotGuard {
            hub: Arc::clone(self),
            session_hash: session_hash.to_owned(),
        })
    }

    pub fn plan_replay(&self, last_event_id: &str) -> ReplayPlan {
        let trimmed = last_event_id.trim();
        let Ok(parsed_id) = trimmed.parse::<u64>() else {
            return ReplayPlan::SnapshotRequired {
                reason: "invalid_last_event_id",
                last_event_id: trimmed.to_owned(),
            };
        };

        let inner = self.inner.lock();
        let latest_id = inner.next_id.saturating_sub(1);
        if parsed_id > latest_id {
            return ReplayPlan::SnapshotRequired {
                reason: "stale_event_id",
                last_event_id: trimmed.to_owned(),
            };
        }
        if parsed_id == latest_id {
            return ReplayPlan::Events(Vec::new());
        }
        match inner.ring.front().map(|e| e.id) {
            Some(oldest_id) if parsed_id.saturating_add(1) >= oldest_id => {
                let events = inner
                    .ring
                    .iter()
                    .filter(|e| e.id > parsed_id)
                    .cloned()
                    .collect();
                ReplayPlan::Events(events)
            }
            _ => ReplayPlan::SnapshotRequired {
                reason: "buffer_overflow",
                last_event_id: trimmed.to_owned(),
            },
        }
    }

    pub fn open_stream(
        self: &Arc<Self>,
        session_hash: String,
        last_event_id: Option<String>,
        auth: Arc<AuthManager>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Response<BoxBody> {
        let slot = match self.try_acquire_slot(&session_hash) {
            Ok(slot) => slot,
            Err(msg) => {
                return json_error_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_sse_connections",
                    msg,
                );
            }
        };

        // Subscribe before computing replay plan so no event between replay and live stream is lost.
        let mut live_rx = self.tx.subscribe();
        let mut revoke_rx = auth.subscribe_revocations();
        let replay = last_event_id.as_deref().map(|id| self.plan_replay(id));
        let heartbeat_interval = self.heartbeat_interval;

        let (tx, rx) = mpsc::channel::<Bytes>(64);

        tokio::spawn(async move {
            let _slot = slot;
            let mut last_sent_id = 0u64;

            // Flush headers immediately with an SSE comment.
            if !send_frame_or_disconnect(
                &tx,
                Bytes::from_static(b": connected\n\n"),
                &session_hash,
                &auth,
                &mut revoke_rx,
                &mut shutdown,
            )
            .await
            {
                return;
            }

            if let Some(plan) = replay {
                match plan {
                    ReplayPlan::Events(events) => {
                        for ev in events {
                            last_sent_id = last_sent_id.max(ev.id);
                            if !send_frame_or_disconnect(
                                &tx,
                                ev.to_wire_bytes(),
                                &session_hash,
                                &auth,
                                &mut revoke_rx,
                                &mut shutdown,
                            )
                            .await
                            {
                                return;
                            }
                        }
                    }
                    ReplayPlan::SnapshotRequired {
                        reason,
                        last_event_id,
                    } => {
                        let frame = snapshot_required_frame(reason, Some(&last_event_id));
                        if !send_frame_or_disconnect(
                            &tx,
                            frame,
                            &session_hash,
                            &auth,
                            &mut revoke_rx,
                            &mut shutdown,
                        )
                        .await
                        {
                            return;
                        }
                    }
                }
            }

            let mut heartbeat = tokio::time::interval(heartbeat_interval);
            // Skip immediate first tick since we just verified session.
            heartbeat.tick().await;

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tx.closed() => {
                        break;
                    }
                    rev = revoke_rx.recv() => {
                        match rev {
                            Ok(SessionRevocation::All) => break,
                            Ok(SessionRevocation::Single(ref hash)) if hash == &session_hash => break,
                            Ok(SessionRevocation::Single(_)) => {}
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if auth.validate_session_by_hash(&session_hash, false).is_none() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = heartbeat.tick() => {
                        if auth.validate_session_by_hash(&session_hash, false).is_none() {
                            break;
                        }
                        if !send_frame_or_disconnect(
                            &tx,
                            Bytes::from_static(b": heartbeat\n\n"),
                            &session_hash,
                            &auth,
                            &mut revoke_rx,
                            &mut shutdown,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    msg = live_rx.recv() => {
                        match msg {
                            Ok(ev) => {
                                if ev.id <= last_sent_id {
                                    continue;
                                }
                                last_sent_id = ev.id;
                                if !send_frame_or_disconnect(
                                    &tx,
                                    ev.to_wire_bytes(),
                                    &session_hash,
                                    &auth,
                                    &mut revoke_rx,
                                    &mut shutdown,
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                let frame = snapshot_required_frame("lagged", None);
                                if !send_frame_or_disconnect(
                                    &tx,
                                    frame,
                                    &session_hash,
                                    &auth,
                                    &mut revoke_rx,
                                    &mut shutdown,
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });

        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store, no-cache, private")
            .header(header::PRAGMA, "no-cache")
            .header("x-accel-buffering", "no")
            .body(SseStreamBody { rx }.boxed())
            .expect("valid SSE response");
        apply_default_security_headers(resp.headers_mut());
        resp
    }
}

fn snapshot_required_frame(reason: &str, last_event_id: Option<&str>) -> Bytes {
    let payload = json!({
        "reason": reason,
        "lastEventId": last_event_id,
    });
    Bytes::from(format!("event: snapshotRequired\ndata: {payload}\n\n"))
}

/// Non-blocking fast path (`try_send`) with bounded backpressure wait that remains responsive
/// to session revocation and server shutdown. Returns `false` when the stream must close so
/// slow consumers never block revocations or hold SSE slots indefinitely.
async fn send_frame_or_disconnect(
    tx: &mpsc::Sender<Bytes>,
    frame: Bytes,
    session_hash: &str,
    auth: &AuthManager,
    revoke_rx: &mut broadcast::Receiver<SessionRevocation>,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    match tx.try_send(frame) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
        Err(mpsc::error::TrySendError::Full(frame)) => {
            let send_fut = tx.send(frame);
            tokio::pin!(send_fut);
            let deadline = tokio::time::sleep(SLOW_CONSUMER_SEND_TIMEOUT);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            return false;
                        }
                    }
                    rev = revoke_rx.recv() => {
                        match rev {
                            Ok(SessionRevocation::All) => return false,
                            Ok(SessionRevocation::Single(ref hash)) if hash == session_hash => {
                                return false;
                            }
                            Ok(SessionRevocation::Single(_)) => {}
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if auth.validate_session_by_hash(session_hash, false).is_none() {
                                    return false;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => return false,
                        }
                    }
                    res = &mut send_fut => {
                        return res.is_ok();
                    }
                    _ = &mut deadline => {
                        tracing::debug!("disconnecting slow SSE consumer after backpressure timeout");
                        return false;
                    }
                }
            }
        }
    }
}

struct SseStreamBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for SseStreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_hub_tracks_monotonic_ids_replay_overflow_and_slot_limits() {
        let hub = SseHub::new();
        let cap = hub.inner.lock().ring_capacity;

        let id1 = hub.publish("runtimeStatus", &json!({"a": 1}));
        let id2 = hub.publish("runtimeStatus", &json!({"a": 2}));
        assert_eq!(id1, 1);
        assert_eq!(id2, 2);

        match hub.plan_replay("1") {
            ReplayPlan::Events(evs) => {
                assert_eq!(evs.len(), 1);
                assert_eq!(evs[0].id, 2);
            }
            other => panic!("Expected incremental replay, got {other:?}"),
        }

        // Overflow ring buffer
        for i in 0..(cap + 5) {
            hub.publish("telemetry", &json!({"i": i}));
        }
        assert!(matches!(
            hub.plan_replay("1"),
            ReplayPlan::SnapshotRequired {
                reason: "buffer_overflow",
                ..
            }
        ));

        // Slot limits: 4 per session, 16 global
        let mut guards = Vec::new();
        for _ in 0..MAX_SSE_PER_SESSION {
            guards.push(hub.try_acquire_slot("sess-a").unwrap());
        }
        assert!(hub.try_acquire_slot("sess-a").is_err());
        drop(guards.pop());
        assert!(hub.try_acquire_slot("sess-a").is_ok());
    }

    #[tokio::test]
    async fn slow_sse_consumer_disconnects_on_revocation_and_releases_slots() {
        let dir = tempfile::tempdir().unwrap();
        let auth = AuthManager::new(dir.path().to_path_buf(), 30).unwrap();
        let hub = SseHub::new();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        // Open a stream and deliberately NEVER poll its response body (slow consumer).
        let _resp_revoked = hub.open_stream(
            "sess-slow-1".to_owned(),
            None,
            Arc::clone(&auth),
            shutdown_rx.clone(),
        );
        assert_eq!(hub.active_connections(), 1);

        // Flood > 80 events so the 64-item mpsc channel fills completely.
        for i in 0..80 {
            hub.publish("telemetry", &json!({ "seq": i }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Revoking all sessions must immediately wake the blocked sender and drop the slot.
        auth.revoke_all_sessions();
        tokio::time::timeout(Duration::from_millis(300), async {
            while hub.active_connections() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("revoked slow SSE consumer must release slot promptly");

        // Even without revocation, a permanently stalled consumer is evicted after backpressure timeout.
        let _resp_stalled = hub.open_stream(
            "sess-slow-2".to_owned(),
            None,
            Arc::clone(&auth),
            shutdown_rx,
        );
        assert_eq!(hub.active_connections(), 1);
        for i in 0..80 {
            hub.publish("telemetry", &json!({ "seq": i }));
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while hub.active_connections() != 0 {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("stalled SSE consumer must be disconnected and free its slot");
    }
}
