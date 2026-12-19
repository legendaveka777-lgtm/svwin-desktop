//! Throughput probes for the server list UI and full auto mode.
//!
//! [`speed_probe`] opens a stream through a real outbound (the same
//! handshake discipline as [`crate::ping::ping_outbound`]) to the neutral
//! Cloudflare download endpoint, requests a small fixed-size body and
//! measures the megabits per second over the whole probe: from opening the
//! proxied stream to the last body byte. Ping and throughput are different
//! signals — a nearer server can be much slower (the T182 field example:
//! 32 Mbit/s at 249 ms versus 9.4 Mbit/s at 190 ms) — so full auto mode
//! lets the measured speed of the fastest-pinging candidates override the
//! ping order.
//!
//! The download goes over plain HTTP/1.1 to port 80, exactly like the
//! `generate_204` latency probe: the inner stream is already carried by the
//! encrypted outbound, and `speed.cloudflare.com/__down` answers with a
//! `Content-Length` body on plain HTTP. No URL-carried secrets exist here
//! (the only query parameter is the requested size), and nothing is logged:
//! errors carry at most the HTTP status line, never the request.
//!
//! Every failure is a [`SpeedError`], never a panic: callers on the JNI
//! boundary map it to "no measurement" and fall back to the ping ranking.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::outbound::{Outbound, OutboundError, Target};

/// Host of the neutral download endpoint.
pub const SPEED_HOST: &str = "speed.cloudflare.com";
/// Port of the neutral download endpoint (plain HTTP, as for the ping probe).
pub const SPEED_PORT: u16 = 80;
/// Endpoint path; the requested size travels in the `bytes` query parameter.
pub const SPEED_PATH_PREFIX: &str = "/__down?bytes=";
/// Default download size of one probe: 512 KiB costs little traffic and is
/// already several TCP windows on a fast path.
pub const DEFAULT_SPEED_BYTES: usize = 512 * 1024;
/// Largest download a single probe may request. The cap keeps a hostile or
/// misbehaving endpoint from turning a probe into a traffic sink.
pub const MAX_SPEED_BYTES: usize = 8 * 1024 * 1024;
/// Default whole-probe deadline (connect, request, download).
pub const DEFAULT_SPEED_TIMEOUT: Duration = Duration::from_secs(10);
/// Concurrency bound of [`speed_probe_batch`].
pub const SPEED_BATCH_PARALLEL: usize = 3;
/// Largest accepted `Content-Length` of a probe body (16 MiB).
const MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;
/// Longest HTTP header block accepted (status line plus headers).
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Target of the standard speed probe: the Cloudflare download endpoint.
pub fn speed_target() -> Target {
    Target {
        address: VlessAddress::Domain(SPEED_HOST.into()),
        port: SPEED_PORT,
    }
}

/// Path of the download request for `bytes` bytes.
pub fn speed_path(bytes: usize) -> String {
    format!("{SPEED_PATH_PREFIX}{bytes}")
}

/// Cooperative cancellation token for speed probes.
///
/// Clones share one flag; cancelling flips it and every probe still running
/// (directly, through the cancellation-aware wait inside the probe) returns
/// [`SpeedError::Cancelled`]. Dropping the probe future cancels it the same
/// way, so the token is for callers that probe from a task they cannot
/// abort directly (the JNI batch runner).
#[derive(Debug, Clone, Default)]
pub struct SpeedCancelToken {
    cancelled: Arc<AtomicBool>,
}

impl SpeedCancelToken {
    /// Creates a fresh, not-cancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels every probe sharing this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Whether [`cancel`](Self::cancel) was called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    async fn wait_for_cancel(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// One finished throughput measurement.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpeedMeasurement {
    /// Download throughput in megabits per second (10^6 bit/s), computed
    /// from the body bytes received over [`elapsed`](Self::elapsed).
    pub mbps: f64,
    /// Body bytes downloaded (headers excluded).
    pub bytes: u64,
    /// Whole-probe time: opening the proxied stream through the last body
    /// byte.
    pub elapsed: Duration,
}

/// Everything that can go wrong while measuring throughput.
#[derive(Debug, thiserror::Error)]
pub enum SpeedError {
    /// The caller asked for an impossible download size (zero or above
    /// [`MAX_SPEED_BYTES`]).
    #[error("invalid probe size: {0} bytes (max {MAX_SPEED_BYTES})")]
    InvalidBytes(usize),
    /// The probe did not finish within its deadline.
    #[error("speed probe timed out")]
    Timeout,
    /// The [`SpeedCancelToken`] was cancelled while the probe ran.
    #[error("speed probe cancelled")]
    Cancelled,
    /// The outbound could not open the proxied stream.
    #[error("outbound speed probe failed: {0}")]
    Outbound(#[source] OutboundError),
    /// Stream I/O failed while sending the request or reading the body.
    #[error("speed probe I/O failed: {0}")]
    Io(#[source] std::io::Error),
    /// The endpoint answered, but not with a usable download (wrong status,
    /// malformed or oversized headers, unsupported chunked framing).
    #[error("unexpected speed probe response: {0}")]
    UnexpectedResponse(String),
    /// The stream ended before the declared (or requested) body arrived.
    #[error("short speed probe body: got {got} of {expected} bytes")]
    ShortBody {
        /// Bytes the probe expected to read.
        expected: u64,
        /// Bytes actually received.
        got: u64,
    },
}

/// Throughput of `bytes` downloaded over `elapsed`, in megabits per second.
#[must_use]
pub fn mbps_from(bytes: u64, elapsed: Duration) -> f64 {
    // A sub-microsecond elapsed (instant local answer) would report an
    // absurd rate; the floor keeps the value finite and honest enough for
    // ranking, which is all the caller does with it.
    let elapsed = elapsed.max(Duration::from_micros(1));
    bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0
}

/// Downloads `bytes` through `outbound` from the neutral speed endpoint and
/// returns the measured throughput in megabits per second.
///
/// Equivalent to [`speed_probe_full`] keeping only the rate; see it for the
/// exact semantics.
/// # Errors
///
/// See [`SpeedError`].
pub async fn speed_probe(
    outbound: &dyn Outbound,
    bytes: usize,
    timeout: Duration,
) -> Result<f64, SpeedError> {
    speed_probe_full(outbound, bytes, timeout)
        .await
        .map(|measurement| measurement.mbps)
}

/// Downloads `bytes` through `outbound` from the neutral speed endpoint and
/// returns the full measurement (rate, body bytes, elapsed time).
///
/// The timer starts before the outbound connects and stops when the last
/// expected body byte has been read, so the rate includes the proxy
/// handshake and the request round trip. The size is validated before any
/// traffic: `0` and anything above [`MAX_SPEED_BYTES`] fail with
/// [`SpeedError::InvalidBytes`] without opening a connection.
///
/// # Errors
///
/// See [`SpeedError`]: a non-200 or malformed answer is
/// [`SpeedError::UnexpectedResponse`], a body cut short is
/// [`SpeedError::ShortBody`], an expired deadline [`SpeedError::Timeout`].
pub async fn speed_probe_full(
    outbound: &dyn Outbound,
    bytes: usize,
    timeout: Duration,
) -> Result<SpeedMeasurement, SpeedError> {
    let cancel = SpeedCancelToken::new();
    speed_probe_inner(
        outbound,
        &speed_target(),
        &speed_path(bytes),
        bytes,
        timeout,
        &cancel,
    )
    .await
}

/// Like [`speed_probe_full`], but stops early when `cancel` flips.
///
/// # Errors
///
/// See [`SpeedError`], plus [`SpeedError::Cancelled`].
pub async fn speed_probe_full_cancellable(
    outbound: &dyn Outbound,
    bytes: usize,
    timeout: Duration,
    cancel: &SpeedCancelToken,
) -> Result<SpeedMeasurement, SpeedError> {
    speed_probe_inner(
        outbound,
        &speed_target(),
        &speed_path(bytes),
        bytes,
        timeout,
        cancel,
    )
    .await
}

/// Like [`speed_probe_full_cancellable`] with an explicit target and
/// request path, for endpoints other than the neutral one (tests drive a
/// local server through a fake outbound this way).
///
/// # Errors
///
/// See [`SpeedError`].
pub async fn speed_probe_target(
    outbound: &dyn Outbound,
    target: Target,
    path: &str,
    bytes: usize,
    timeout: Duration,
    cancel: &SpeedCancelToken,
) -> Result<SpeedMeasurement, SpeedError> {
    speed_probe_inner(outbound, &target, path, bytes, timeout, cancel).await
}

async fn speed_probe_inner(
    outbound: &dyn Outbound,
    target: &Target,
    path: &str,
    bytes: usize,
    timeout: Duration,
    cancel: &SpeedCancelToken,
) -> Result<SpeedMeasurement, SpeedError> {
    if bytes == 0 || bytes > MAX_SPEED_BYTES {
        return Err(SpeedError::InvalidBytes(bytes));
    }
    if cancel.is_cancelled() {
        return Err(SpeedError::Cancelled);
    }
    let work = probe_download(outbound, target.clone(), path, bytes);
    tokio::select! {
        biased;
        () = cancel.wait_for_cancel() => Err(SpeedError::Cancelled),
        result = tokio::time::timeout_at(crate::ping::probe_deadline(timeout), work) => {
            result.map_err(|_| SpeedError::Timeout)?
        }
    }
}

async fn probe_download(
    outbound: &dyn Outbound,
    target: Target,
    path: &str,
    bytes: usize,
) -> Result<SpeedMeasurement, SpeedError> {
    let host = probe_host(&target.address);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SvWin/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let started = std::time::Instant::now();
    let mut stream = outbound
        .connect(target)
        .await
        .map_err(SpeedError::Outbound)?;
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(SpeedError::Io)?;
    stream.flush().await.map_err(SpeedError::Io)?;

    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let headers = read_headers(&mut reader).await?;
    let body_bytes = read_body(&mut reader, headers, bytes as u64).await?;
    let elapsed = started.elapsed();
    if body_bytes == 0 {
        return Err(SpeedError::UnexpectedResponse(
            "empty download body".to_owned(),
        ));
    }
    Ok(SpeedMeasurement {
        mbps: mbps_from(body_bytes, elapsed),
        bytes: body_bytes,
        elapsed,
    })
}

struct ResponseHeaders {
    content_length: Option<u64>,
    chunked: bool,
}

async fn read_headers<R>(reader: &mut BufReader<R>) -> Result<ResponseHeaders, SpeedError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut total = 0usize;
    let mut status_line = String::new();
    let mut content_length = None;
    let mut chunked = false;
    loop {
        let line = read_header_line(reader, &mut total).await?;
        if status_line.is_empty() {
            status_line = line.trim_end().to_owned();
            validate_status_line(&status_line)?;
            continue;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse::<u64>().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    Ok(ResponseHeaders {
        content_length,
        chunked,
    })
}

/// Reads one CRLF/LF-terminated header line, rejecting a header block over
/// [`MAX_HEADER_BYTES`] no matter how the bytes are chunked (a peer sending
/// one endless line cannot grow the buffer without bound).
async fn read_header_line<R>(
    reader: &mut BufReader<R>,
    total: &mut usize,
) -> Result<String, SpeedError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(SpeedError::Io)?;
        if available.is_empty() {
            if line.is_empty() {
                return Err(SpeedError::UnexpectedResponse(
                    "response ended inside the headers".to_owned(),
                ));
            }
            break;
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        let chunk: Vec<u8> = available[..take].to_vec();
        let consumed = chunk.len();
        reader.consume(consumed);
        *total += consumed;
        if *total > MAX_HEADER_BYTES {
            return Err(SpeedError::UnexpectedResponse(
                "response headers too large".to_owned(),
            ));
        }
        let done = newline.is_some();
        line.extend_from_slice(&chunk);
        if done {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

fn validate_status_line(line: &str) -> Result<(), SpeedError> {
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") || status != "200" {
        return Err(SpeedError::UnexpectedResponse(line.to_owned()));
    }
    Ok(())
}

async fn read_body<R>(
    reader: &mut BufReader<R>,
    headers: ResponseHeaders,
    requested: u64,
) -> Result<u64, SpeedError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    if headers.chunked {
        // The neutral endpoint answers with Content-Length; a chunked
        // answer is not the endpoint this probe measures, and decoding it
        // would mix framing cost into the rate.
        return Err(SpeedError::UnexpectedResponse(
            "chunked download body is not supported".to_owned(),
        ));
    }
    let mut buffer = [0u8; 16 * 1024];
    if let Some(expected) = headers.content_length {
        if expected > MAX_BODY_BYTES {
            return Err(SpeedError::UnexpectedResponse(format!(
                "download body too large: {expected} bytes"
            )));
        }
        let mut got = 0u64;
        while got < expected {
            let want =
                usize::try_from((expected - got).min(buffer.len() as u64)).unwrap_or(buffer.len());
            let read = reader
                .read(&mut buffer[..want])
                .await
                .map_err(SpeedError::Io)?;
            if read == 0 {
                return Err(SpeedError::ShortBody { expected, got });
            }
            got += read as u64;
        }
        return Ok(got);
    }
    // No Content-Length: the body ends with the connection (`Connection:
    // close` was requested), so read to EOF and require the full size.
    let mut got = 0u64;
    loop {
        let read = reader.read(&mut buffer).await.map_err(SpeedError::Io)?;
        if read == 0 {
            break;
        }
        got += read as u64;
        if got > MAX_BODY_BYTES {
            return Err(SpeedError::UnexpectedResponse(
                "download body too large".to_owned(),
            ));
        }
    }
    if got < requested {
        return Err(SpeedError::ShortBody {
            expected: requested,
            got,
        });
    }
    Ok(got)
}

fn probe_host(address: &VlessAddress) -> String {
    match address {
        VlessAddress::Domain(domain) => domain.to_string(),
        VlessAddress::Ipv4(ip) => ip.to_string(),
        VlessAddress::Ipv6(ip) => format!("[{ip}]"),
    }
}

/// One candidate of a [`speed_probe_batch`] run.
pub struct SpeedBatchItem {
    /// Candidate tag, echoed back for correlation with the caller's list.
    pub tag: String,
    /// Measurement, or the failure that prevented one (per-candidate
    /// failures never fail the batch).
    pub result: Result<SpeedMeasurement, SpeedError>,
}

/// Measures every candidate, at most [`SPEED_BATCH_PARALLEL`] at a time.
///
/// Results come back in candidate order regardless of completion order.
/// `bytes` is validated per candidate, so an invalid size yields one
/// [`SpeedError::InvalidBytes`] item per candidate instead of a batch
/// failure. Cancellation stops every pending and running probe.
#[must_use]
pub async fn speed_probe_batch(
    candidates: &[(String, Arc<dyn Outbound>)],
    bytes: usize,
    timeout: Duration,
    cancel: &SpeedCancelToken,
) -> Vec<SpeedBatchItem> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(SPEED_BATCH_PARALLEL));
    let mut tasks = tokio::task::JoinSet::new();
    for (index, (tag, outbound)) in candidates.iter().enumerate() {
        let permit_semaphore = Arc::clone(&semaphore);
        let outbound = Arc::clone(outbound);
        let cancel = cancel.clone();
        let tag = tag.clone();
        tasks.spawn(async move {
            let result = match permit_semaphore.acquire().await {
                Ok(_permit) => {
                    speed_probe_inner(
                        outbound.as_ref(),
                        &speed_target(),
                        &speed_path(bytes),
                        bytes,
                        timeout,
                        &cancel,
                    )
                    .await
                }
                Err(_) => Err(SpeedError::Cancelled),
            };
            (index, tag, result)
        });
    }
    let mut slots: Vec<Option<SpeedBatchItem>> = Vec::new();
    slots.resize_with(candidates.len(), || None);
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((index, tag, result)) => {
                slots[index] = Some(SpeedBatchItem { tag, result });
            }
            Err(error) => {
                // A panicked probe task must not lose the rest of the
                // batch; its slot (unknown index from the error alone) is
                // filled below from the still-empty slots.
                log::warn!("speed probe task failed: {error}");
            }
        }
    }
    slots
        .into_iter()
        .enumerate()
        .map(|(index, slot)| {
            slot.unwrap_or_else(|| SpeedBatchItem {
                tag: candidates[index].0.clone(),
                result: Err(SpeedError::Io(std::io::Error::other(
                    "speed probe task failed",
                ))),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::outbound::BoxedStream;

    const TIMEOUT: Duration = Duration::from_secs(2);

    /// What the fake endpoint answers after it has read the request.
    #[derive(Clone)]
    enum Reply {
        /// `200` with `Content-Length`, body sent in `chunks` separated
        /// by `gap`.
        Body {
            chunks: Vec<Vec<u8>>,
            gap: Duration,
            content_length: bool,
        },
        /// Non-200 status line.
        Status(&'static str),
        /// Accept the request and never answer.
        Silent,
        /// 200 with one header line far over the accepted header budget.
        HugeHeaders,
    }

    struct FakeOutbound {
        reply: Reply,
        connect_error: Option<String>,
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        connects: Arc<AtomicUsize>,
        seen_path: Arc<Mutex<Option<String>>>,
    }

    impl FakeOutbound {
        fn new(reply: Reply) -> Self {
            Self {
                reply,
                connect_error: None,
                active: Arc::new(AtomicUsize::new(0)),
                peak: Arc::new(AtomicUsize::new(0)),
                connects: Arc::new(AtomicUsize::new(0)),
                seen_path: Arc::new(Mutex::new(None)),
            }
        }

        fn failing(message: &str) -> Self {
            Self {
                reply: Reply::Silent,
                connect_error: Some(message.to_owned()),
                ..Self::new(Reply::Silent)
            }
        }
    }

    impl Outbound for FakeOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>,
        > {
            let reply = self.reply.clone();
            let active = Arc::clone(&self.active);
            let peak = Arc::clone(&self.peak);
            let connects = Arc::clone(&self.connects);
            let seen_path = Arc::clone(&self.seen_path);
            let connect_error = self.connect_error.clone();
            Box::pin(async move {
                connects.fetch_add(1, Ordering::Relaxed);
                if let Some(message) = connect_error {
                    return Err(OutboundError::Unsupported(message));
                }
                let now = active.fetch_add(1, Ordering::Relaxed) + 1;
                peak.fetch_max(now, Ordering::Relaxed);
                let (client, mut server) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    // Read the request head, then answer per the script.
                    let mut request = Vec::new();
                    let mut byte = [0u8; 1];
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                        if server.read_exact(&mut byte).await.is_err() {
                            active.fetch_sub(1, Ordering::Relaxed);
                            return;
                        }
                        request.push(byte[0]);
                    }
                    let path = String::from_utf8_lossy(&request)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    *seen_path.lock().expect("path mutex") = Some(path);
                    match reply {
                        Reply::Body {
                            chunks,
                            gap,
                            content_length,
                        } => {
                            let total: usize = chunks.iter().map(Vec::len).sum();
                            let mut head =
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                                    .to_owned();
                            if content_length {
                                head.push_str(&format!("Content-Length: {total}\r\n"));
                            }
                            head.push_str("\r\n");
                            let _ = server.write_all(head.as_bytes()).await;
                            let last = chunks.len().saturating_sub(1);
                            for (index, chunk) in chunks.iter().enumerate() {
                                if server.write_all(chunk).await.is_err() {
                                    break;
                                }
                                if index < last && !gap.is_zero() {
                                    tokio::time::sleep(gap).await;
                                }
                            }
                            let _ = server.flush().await;
                        }
                        Reply::Status(status) => {
                            let _ = server
                                .write_all(
                                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n")
                                        .as_bytes(),
                                )
                                .await;
                        }
                        Reply::Silent => {
                            let mut byte = [0u8; 1];
                            let _ = server.read_exact(&mut byte).await;
                        }
                        Reply::HugeHeaders => {
                            let mut response = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
                            response.extend(std::iter::repeat_n(b'x', 32 * 1024));
                            response.extend_from_slice(b"\r\nContent-Length: 8\r\n\r\n12345678");
                            let _ = server.write_all(&response).await;
                        }
                    }
                    active.fetch_sub(1, Ordering::Relaxed);
                });
                Ok(Box::new(client) as BoxedStream)
            })
        }
    }

    fn body_reply(bytes: usize, gap: Duration) -> Reply {
        // Two halves with a gap between them: the elapsed time is dominated
        // by the gap, so the expected rate is `bytes * 8 / gap`.
        let half = bytes / 2;
        Reply::Body {
            chunks: vec![vec![7u8; half], vec![9u8; bytes - half]],
            gap,
            content_length: true,
        }
    }

    #[test]
    fn mbps_from_computes_megabits_per_second() {
        assert!((mbps_from(1_000_000, Duration::from_secs(1)) - 8.0).abs() < 1e-9);
        assert!((mbps_from(512 * 1024, Duration::from_millis(131)) - 32.0).abs() < 0.5);
        // A zero elapsed is floored instead of dividing by zero.
        assert!(mbps_from(1024, Duration::ZERO).is_finite());
    }

    #[tokio::test]
    async fn speed_probe_measures_the_download_rate() {
        let bytes = 64 * 1024;
        let gap = Duration::from_millis(100);
        let outbound = FakeOutbound::new(body_reply(bytes, gap));

        let measured = speed_probe_full(&outbound, bytes, TIMEOUT)
            .await
            .expect("local download succeeds");

        assert_eq!(measured.bytes, bytes as u64);
        assert!(
            measured.elapsed >= gap,
            "elapsed {:?} must include the gap",
            measured.elapsed
        );
        let expected = mbps_from(bytes as u64, gap);
        assert!(
            measured.mbps > expected * 0.5 && measured.mbps < expected * 2.0,
            "mbps {} vs expected ~{expected}",
            measured.mbps
        );
        let path = outbound
            .seen_path
            .lock()
            .expect("path")
            .clone()
            .expect("request seen");
        assert!(
            path.starts_with(&format!("GET {SPEED_PATH_PREFIX}{bytes} ")),
            "path: {path}"
        );
    }

    #[tokio::test]
    async fn speed_probe_reads_a_close_delimited_body() {
        let bytes = 32 * 1024;
        let outbound = FakeOutbound::new(Reply::Body {
            chunks: vec![vec![1u8; bytes]],
            gap: Duration::ZERO,
            content_length: false,
        });

        let measured = speed_probe_full(&outbound, bytes, TIMEOUT)
            .await
            .expect("close-delimited body succeeds");
        assert_eq!(measured.bytes, bytes as u64);
        assert!(measured.mbps > 0.0);
    }

    #[tokio::test]
    async fn speed_probe_rejects_a_non_200_answer() {
        let outbound = FakeOutbound::new(Reply::Status("503 Service Unavailable"));
        let error = speed_probe_full(&outbound, 1024, TIMEOUT)
            .await
            .expect_err("503 is not a download");
        assert!(
            matches!(error, SpeedError::UnexpectedResponse(_)),
            "unexpected: {error:?}"
        );
    }

    #[tokio::test]
    async fn speed_probe_reports_a_short_body() {
        // The close-delimited body holds 1024 bytes but 4096 were asked.
        let close_delimited = FakeOutbound::new(Reply::Body {
            chunks: vec![vec![3u8; 1024]],
            gap: Duration::ZERO,
            content_length: false,
        });
        let error = speed_probe_full(&close_delimited, 4096, TIMEOUT)
            .await
            .expect_err("1024 of 4096 bytes is short");
        assert!(
            matches!(
                error,
                SpeedError::ShortBody {
                    expected: 4096,
                    got: 1024
                }
            ),
            "unexpected: {error:?}"
        );
    }

    #[tokio::test]
    async fn speed_probe_rejects_oversized_headers() {
        let outbound = FakeOutbound::new(Reply::HugeHeaders);
        let error = speed_probe_full(&outbound, 8, TIMEOUT)
            .await
            .expect_err("an endless header line is not a download");
        assert!(
            matches!(error, SpeedError::UnexpectedResponse(ref message) if message.contains("too large")),
            "unexpected: {error:?}"
        );
    }

    #[tokio::test]
    async fn speed_probe_times_out_on_a_silent_server() {
        let outbound = FakeOutbound::new(Reply::Silent);
        let started = std::time::Instant::now();
        let error = speed_probe_full(&outbound, 1024, Duration::from_millis(150))
            .await
            .expect_err("silent server must time out");
        assert!(
            matches!(error, SpeedError::Timeout),
            "unexpected: {error:?}"
        );
        assert!(started.elapsed() >= Duration::from_millis(150));
    }

    #[tokio::test]
    async fn huge_timeout_does_not_overflow_the_deadline() {
        // The JNI boundary passes any jlong of milliseconds: Duration::MAX
        // used to panic in the timeout deadline before the probe ran.
        let outbound = FakeOutbound::new(body_reply(4096, Duration::ZERO));
        let measured = speed_probe_full(&outbound, 4096, Duration::MAX)
            .await
            .expect("local download succeeds");
        assert_eq!(measured.bytes, 4096);
    }

    #[tokio::test]
    async fn speed_probe_reports_outbound_failures() {
        let outbound = FakeOutbound::failing("no route");
        let error = speed_probe_full(&outbound, 1024, TIMEOUT)
            .await
            .expect_err("refused outbound must fail");
        assert!(
            matches!(error, SpeedError::Outbound(_)),
            "unexpected: {error:?}"
        );
    }

    #[tokio::test]
    async fn speed_probe_validates_the_size_before_connecting() {
        let outbound = FakeOutbound::new(body_reply(1024, Duration::ZERO));
        for bytes in [0usize, MAX_SPEED_BYTES + 1] {
            let error = speed_probe_full(&outbound, bytes, TIMEOUT)
                .await
                .expect_err("invalid size must fail");
            assert!(
                matches!(error, SpeedError::InvalidBytes(found) if found == bytes),
                "unexpected: {error:?}"
            );
        }
        assert_eq!(
            outbound.connects.load(Ordering::Relaxed),
            0,
            "no traffic for invalid sizes"
        );
    }

    #[tokio::test]
    async fn speed_probe_honours_cancellation() {
        let outbound = FakeOutbound::new(body_reply(64 * 1024, Duration::from_secs(5)));
        let cancel = SpeedCancelToken::new();
        let canceller = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                cancel.cancel();
            })
        };
        let started = std::time::Instant::now();
        let error = speed_probe_full_cancellable(&outbound, 64 * 1024, TIMEOUT, &cancel)
            .await
            .expect_err("cancelled probe returns promptly");
        canceller.await.expect("canceller task");
        assert!(
            matches!(error, SpeedError::Cancelled),
            "unexpected: {error:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn speed_probe_cancelled_before_start_never_connects() {
        let outbound = FakeOutbound::new(body_reply(1024, Duration::ZERO));
        let cancel = SpeedCancelToken::new();
        cancel.cancel();
        let error = speed_probe_full_cancellable(&outbound, 1024, TIMEOUT, &cancel)
            .await
            .expect_err("pre-cancelled probe fails");
        assert!(
            matches!(error, SpeedError::Cancelled),
            "unexpected: {error:?}"
        );
        assert_eq!(outbound.connects.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn speed_probe_batch_is_bounded_and_keeps_order() {
        // Six candidates, each download stalls 80 ms between halves: run
        // serially that is ~480 ms; bounded at three in flight it is ~160 ms
        // and the observed peak concurrency never exceeds the bound.
        let bytes = 32 * 1024;
        let mut candidates: Vec<(String, Arc<dyn Outbound>)> = Vec::new();
        let mut fakes: Vec<Arc<FakeOutbound>> = Vec::new();
        for index in 0..6 {
            let mut fake = FakeOutbound::new(body_reply(bytes, Duration::from_millis(80)));
            // Every candidate shares the bookkeeping of the first fake so
            // the peak across the batch is observable.
            if let Some(first) = fakes.first() {
                fake.active = Arc::clone(&first.active);
                fake.peak = Arc::clone(&first.peak);
            }
            let arc = Arc::new(fake);
            fakes.push(Arc::clone(&arc));
            candidates.push((format!("server-{index}"), arc as Arc<dyn Outbound>));
        }

        let started = std::time::Instant::now();
        let items = speed_probe_batch(&candidates, bytes, TIMEOUT, &SpeedCancelToken::new()).await;

        assert_eq!(items.len(), 6);
        for (index, item) in items.iter().enumerate() {
            assert_eq!(item.tag, format!("server-{index}"), "order preserved");
            assert!(item.result.is_ok(), "candidate {index}: {:?}", item.result);
        }
        let peak = fakes[0].peak.load(Ordering::Relaxed);
        assert!(
            peak <= SPEED_BATCH_PARALLEL,
            "peak concurrency {peak} over the bound"
        );
        assert_eq!(
            peak, SPEED_BATCH_PARALLEL,
            "three probes really ran together"
        );
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "batch took {:?}; serial would be ~480 ms",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn speed_probe_batch_isolates_failures() {
        let good: Arc<dyn Outbound> = Arc::new(FakeOutbound::new(body_reply(8192, Duration::ZERO)));
        let bad: Arc<dyn Outbound> = Arc::new(FakeOutbound::failing("down"));
        let candidates = vec![("good".to_owned(), good), ("bad".to_owned(), bad)];

        let items = speed_probe_batch(&candidates, 8192, TIMEOUT, &SpeedCancelToken::new()).await;

        assert_eq!(items.len(), 2);
        assert!(
            items[0].result.is_ok(),
            "good candidate: {:?}",
            items[0].result
        );
        assert!(
            matches!(items[1].result, Err(SpeedError::Outbound(_))),
            "bad candidate: {:?}",
            items[1].result
        );
    }
}
