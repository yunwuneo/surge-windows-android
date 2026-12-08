use crate::{CapturedBodyData, MAX_CAPTURED_BODY_BYTES};
use bytes::{Bytes, BytesMut};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full};
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    io::{self, Read},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) type BodyError = Box<dyn std::error::Error + Send + Sync>;
pub(super) type ProxyBody = UnsyncBoxBody<Bytes, BodyError>;

pub(super) fn full(bytes: impl Into<Bytes>) -> ProxyBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub(super) struct PrefixStream {
    prefix: VecDeque<Frame<Bytes>>,
    prefix_len: u64,
    rest: ProxyBody,
}

impl Body for PrefixStream {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if let Some(frame) = self.prefix.pop_front() {
            if let Some(bytes) = frame.data_ref() {
                self.prefix_len -= bytes.len() as u64;
            }
            return Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let remaining = self.rest.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(self.prefix_len.saturating_add(remaining.lower()));
        if let Some(upper) = remaining
            .upper()
            .and_then(|upper| self.prefix_len.checked_add(upper))
        {
            hint.set_upper(upper);
        }
        hint
    }
}

/// Returns replayable original frames and a body view only when the complete stream fits.
pub(super) async fn read_prefix(
    mut body: ProxyBody,
    limit: usize,
) -> Result<(ProxyBody, Option<Bytes>), BodyError> {
    if body.size_hint().lower() > limit as u64 {
        return Ok((body, None));
    }
    let mut frames = VecDeque::new();
    let mut prefix = BytesMut::new();
    let mut complete = true;
    while let Some(frame) = body.frame().await {
        match frame?.into_data() {
            Ok(data) if data.len() <= limit - prefix.len() => prefix.extend_from_slice(&data),
            Ok(data) => {
                frames.push_back(Frame::data(data));
                complete = false;
                break;
            }
            Err(trailers) => {
                frames.push_back(trailers);
                break;
            }
        }
    }
    let prefix = prefix.freeze();
    if complete && frames.is_empty() {
        // A fully consumed body without trailers has a reliable length even if it arrived chunked.
        return Ok((full(prefix.clone()), Some(prefix)));
    }
    let view = complete.then(|| prefix.clone());
    if !prefix.is_empty() {
        frames.push_front(Frame::data(prefix));
    }
    let prefix_len = frames
        .iter()
        .filter_map(Frame::data_ref)
        .map(|data| data.len() as u64)
        .sum();
    Ok((
        PrefixStream {
            prefix: frames,
            prefix_len,
            rest: body,
        }
        .boxed_unsync(),
        view,
    ))
}

pub(super) async fn script_body(
    bytes: &Bytes,
    encodings: &[String],
    limit: usize,
    binary: bool,
) -> io::Result<Bytes> {
    if bytes.len() > limit {
        return Err(over_limit());
    }
    if binary || encodings.iter().all(|encoding| encoding == "identity") {
        return Ok(bytes.clone());
    }
    let mut bytes = bytes.clone();
    let encodings = encodings.to_vec();
    tokio::task::spawn_blocking(move || {
        for encoding in encodings.iter().rev() {
            bytes = match encoding.as_str() {
                "identity" => bytes,
                "gzip" | "x-gzip" => {
                    decode(flate2::read::MultiGzDecoder::new(bytes.as_ref()), limit)?
                }
                "br" => decode(brotli::Decompressor::new(bytes.as_ref(), 8192), limit)?,
                "deflate" if has_zlib_header(&bytes) => {
                    decode(flate2::read::ZlibDecoder::new(bytes.as_ref()), limit)?
                }
                "deflate" => decode(flate2::read::DeflateDecoder::new(bytes.as_ref()), limit)?,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Unsupported content encoding",
                    ))
                }
            };
        }
        Ok(bytes)
    })
    .await
    .map_err(io::Error::other)?
}

fn has_zlib_header(bytes: &[u8]) -> bool {
    if let [cmf, flg, ..] = bytes {
        cmf & 0x0f == 8 && cmf >> 4 <= 7 && u16::from_be_bytes([*cmf, *flg]).is_multiple_of(31)
    } else {
        false
    }
}

fn decode(reader: impl Read, limit: usize) -> io::Result<Bytes> {
    let mut output = Vec::new();
    reader.take((limit + 1) as u64).read_to_end(&mut output)?;
    if output.len() > limit {
        return Err(over_limit());
    }
    Ok(Bytes::from(output))
}

fn over_limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        "Script body exceeds the size limit",
    )
}

#[derive(Default)]
pub(super) struct BodyCapture {
    bytes: Vec<u8>,
    complete: bool,
}

impl BodyCapture {
    fn extend(&mut self, data: &[u8]) {
        let length = data.len().min(MAX_CAPTURED_BODY_BYTES - self.bytes.len());
        let needed = self.bytes.len() + length;
        if needed > self.bytes.capacity() {
            let capacity = needed
                .max(self.bytes.capacity() * 2)
                .min(MAX_CAPTURED_BODY_BYTES);
            self.bytes.reserve_exact(capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(&data[..length]);
    }

    pub(super) fn take(
        &mut self,
        total_bytes: u64,
        content_type: &Option<String>,
        content_encoding: &Option<String>,
    ) -> Option<CapturedBodyData> {
        let bytes = std::mem::take(&mut self.bytes);
        (!bytes.is_empty()).then(|| CapturedBodyData {
            truncated: !self.complete || total_bytes > bytes.len() as u64,
            bytes,
            total_bytes,
            content_type: content_type.clone(),
            content_encoding: content_encoding.clone(),
        })
    }
}

pub(super) type Capture = Arc<Mutex<BodyCapture>>;

pub(super) fn track_body(
    body: ProxyBody,
    bytes: Arc<AtomicU64>,
    capture: Option<Capture>,
    on_complete: Option<Box<dyn FnOnce() + Send>>,
) -> ProxyBody {
    let mut tracked = TrackedBody {
        body,
        bytes,
        capture,
        on_complete,
    };
    if tracked.body.is_end_stream() {
        tracked.complete(true);
    }
    tracked.boxed_unsync()
}

struct TrackedBody {
    body: ProxyBody,
    bytes: Arc<AtomicU64>,
    capture: Option<Capture>,
    on_complete: Option<Box<dyn FnOnce() + Send>>,
}

impl TrackedBody {
    fn complete(&mut self, eof: bool) {
        if let Some(capture) = self.capture.take() {
            capture.lock().complete = eof;
        }
        if let Some(complete) = self.on_complete.take() {
            complete();
        }
    }
}

impl Drop for TrackedBody {
    fn drop(&mut self) {
        self.complete(false);
    }
}

impl Body for TrackedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        if let Some(Ok(frame)) = &frame {
            if let Some(bytes) = frame.data_ref() {
                if let Some(capture) = &self.capture {
                    capture.lock().extend(bytes);
                }
                self.bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            }
        }
        if !matches!(frame, Some(Ok(_))) || self.body.is_end_stream() {
            self.complete(!matches!(frame, Some(Err(_))));
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(super) struct MeteredIo<'a, T>(pub T, pub &'a AtomicU64);

impl<T: AsyncRead + Unpin> AsyncRead for MeteredIo<'_, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, buffer))?;
        self.1
            .fetch_add((buffer.filled().len() - before) as u64, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for MeteredIo<'_, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use http_body_util::StreamBody;
    use std::io::Write;

    #[tokio::test]
    async fn prefix_replays_data_frames_and_trailers_after_overflow() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-checksum", "test".parse().unwrap());
        let frames = vec![
            Ok(Frame::data(Bytes::from_static(b"hello"))),
            Ok(Frame::data(Bytes::from_static(b" world"))),
            Ok(Frame::data(Bytes::from_static(b"!"))),
            Ok(Frame::trailers(trailers.clone())),
        ];
        let stream = StreamBody::new(stream::iter(frames)).boxed_unsync();
        let (replayed, view) = read_prefix(stream, 5).await.unwrap();
        assert!(view.is_none());
        let all = replayed.collect().await.unwrap();
        assert_eq!(all.trailers(), Some(&trailers));
        assert_eq!(all.to_bytes(), "hello world!");
    }

    #[tokio::test]
    async fn decompression_is_limited_for_gzip_deflate_and_brotli() {
        let payload = [b'x'; 1024];
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut raw =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&payload).unwrap();
        raw.write_all(&payload).unwrap();
        zlib.write_all(&payload).unwrap();
        let mut br = Vec::new();
        brotli::CompressorWriter::new(&mut br, 4096, 3, 20)
            .write_all(&payload)
            .unwrap();
        for (format, encoded) in [
            ("gzip", gzip.finish().unwrap()),
            ("deflate", raw.finish().unwrap()),
            ("deflate", zlib.finish().unwrap()),
            ("br", br),
        ] {
            let encoded = Bytes::from(encoded);
            let format = [format.to_string()];
            assert_eq!(
                script_body(&encoded, &format, payload.len(), false)
                    .await
                    .unwrap()
                    .as_ref(),
                &payload
            );
            assert_eq!(
                script_body(&encoded, &format, 64, false)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::FileTooLarge
            );
            assert_eq!(
                script_body(&encoded, &format, 64, true).await.unwrap(),
                encoded
            );
        }
    }
}
