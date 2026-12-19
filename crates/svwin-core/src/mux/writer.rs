//! The mux frame writer: many logical sessions feed one physical write half.
//!
//! A mux connection is a single byte stream shared by up to 65535 sessions, so
//! every outbound frame of every session has to be serialized somewhere. This
//! module owns that boundary: [`OutFrame`] is one frame handed over by a
//! session, and [`MuxWriter`] is the component that turns concurrent
//! submissions into ordered writes on the physical stream.
//!
//! The contract a writer must keep:
//!
//! - **Per-session order.** Frames of one session reach the wire in submission
//!   order. Order between sessions is free.
//! - **One physical stream.** Only the writer touches the write half, so the
//!   encoded frames never interleave inside a frame.
//! - **Completion means written.** The future returned by [`MuxWriter::write`]
//!   resolves only after every submitted frame has been handed to the
//!   physical stream; on error it resolves with the I/O error.
//! - **End is never lost.** An `End` frame submitted after the last data
//!   frame of a session is written after it (the session awaits its write
//!   before sending `End`).
//! - **Close is idempotent.** [`MuxWriter::close`] fails whatever is queued,
//!   shuts the write half down and makes later writes fail.

use std::future::Future;
use std::io;

use bytes::{BufMut, Bytes, BytesMut};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::sync::{mpsc, oneshot};

use crate::outbound::BoxedStream;

/// Metadata that precedes the payload of a frame.
#[derive(Debug, Clone)]
pub struct FrameTarget {
    /// Destination address carried by `New` (and by XUDP `Keep`) frames.
    pub address: VlessAddress,
    /// Destination port.
    pub port: u16,
    /// [`NETWORK_TCP`] or [`NETWORK_UDP`].
    pub network: u8,
    /// XUDP flow id, sent after the address on the first UDP frame.
    pub global_id: Option<[u8; 8]>,
}

/// One outbound mux frame.
#[derive(Debug, Clone)]
pub struct OutFrame {
    /// Session id (`0` is reserved for connection-level frames).
    pub session: u16,
    /// [`STATUS_NEW`], [`STATUS_KEEP`], [`STATUS_END`] or [`STATUS_KEEPALIVE`].
    pub status: u8,
    /// [`OPTION_DATA`] and/or [`OPTION_ERROR`].
    pub option: u8,
    /// Destination metadata, for `New` and XUDP frames.
    pub target: Option<FrameTarget>,
    /// Frame payload; empty unless [`OPTION_DATA`] is set.
    pub payload: Bytes,
}

impl OutFrame {
    /// A `New` frame that opens a TCP session towards `target`.
    pub fn new(session: u16, target: FrameTarget) -> Self {
        Self {
            session,
            status: STATUS_NEW,
            option: 0,
            target: Some(target),
            payload: Bytes::new(),
        }
    }

    /// A `Keep` data frame without destination metadata.
    pub fn data(session: u16, payload: Bytes) -> Self {
        Self {
            session,
            status: STATUS_KEEP,
            option: OPTION_DATA,
            target: None,
            payload,
        }
    }

    /// A `New` data frame (first XUDP packet) carrying the destination.
    pub fn data_new(session: u16, target: FrameTarget, payload: Bytes) -> Self {
        Self {
            session,
            status: STATUS_NEW,
            option: OPTION_DATA,
            target: Some(target),
            payload,
        }
    }

    /// An `End` frame closing one direction of `session`.
    pub fn end(session: u16) -> Self {
        Self {
            session,
            status: STATUS_END,
            option: 0,
            target: None,
            payload: Bytes::new(),
        }
    }

    /// A connection-level `KeepAlive` frame.
    pub fn keepalive() -> Self {
        Self {
            session: 0,
            status: STATUS_KEEPALIVE,
            option: 0,
            target: None,
            payload: Bytes::new(),
        }
    }

    /// Bytes this frame occupies on the wire (header included).
    pub fn wire_len(&self) -> usize {
        let address = match &self.target {
            Some(target) => {
                let addr = match &target.address {
                    VlessAddress::Ipv4(_) => 4,
                    VlessAddress::Ipv6(_) => 16,
                    VlessAddress::Domain(domain) => 1 + domain.len(),
                };
                // network, port, address type, address, optional global id
                1 + 2 + 1 + addr + usize::from(target.global_id.is_some())
            }
            None => 0,
        };
        2 + 4
            + address
            + if self.option & OPTION_DATA != 0 {
                2 + self.payload.len()
            } else {
                0
            }
    }
}

// Wire constants, mirrored from Xray's `proxy/vless/multiplex/frame.go`.
/// Opens a session and carries the destination.
pub const STATUS_NEW: u8 = 0x01;
/// Carries payload (and the destination again for XUDP).
pub const STATUS_KEEP: u8 = 0x02;
/// Closes one direction of a session.
pub const STATUS_END: u8 = 0x03;
/// Connection-level keepalive; ignored by current Xray.
pub const STATUS_KEEPALIVE: u8 = 0x04;
/// The frame carries payload.
pub const OPTION_DATA: u8 = 0x01;
/// The frame reports an error.
pub const OPTION_ERROR: u8 = 0x02;
/// TCP destination.
pub const NETWORK_TCP: u8 = 0x01;
/// UDP destination (XUDP).
pub const NETWORK_UDP: u8 = 0x02;

/// Serializes frames of many sessions onto one physical write half.
pub trait MuxWriter: Send + Sync {
    /// Submits `frames` in order; resolves when they are on the wire.
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send;

    /// Resolves when every frame submitted before this call is written and the
    /// physical stream is flushed.
    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send;

    /// Stops the writer, fails queued frames and shuts the write half down.
    fn close(&self) -> impl Future<Output = ()> + Send;
}

// ---------------------------------------------------------------------------
// Production writer: four encoder shards feed one physical writer
// ---------------------------------------------------------------------------
//
// The tournament (`svwin-bench/benches/mux_tournament.rs`, T39) showed this
// structure ahead of a single lock-guarded writer: encoding is spread over
// four shard tasks that each coalesce up to 32 frames, and one writer task
// owns the physical half and turns batches into whole writes. Sessions are
// pinned to a shard by id, so frames of one session keep their order.

/// Encoder shards per mux connection.
const SHARDS: usize = 4;
/// Frames queued per shard.
const SHARD_QUEUE: usize = 32;
/// Encoded batches queued for the physical writer.
const WRITER_QUEUE: usize = 8;
/// Frames coalesced into one physical write per shard turn.
const FRAMES_PER_BATCH: usize = 32;

/// One submission: frames of one session and the completion of the call.
struct Job {
    frames: Vec<OutFrame>,
    done: oneshot::Sender<io::Result<()>>,
}

enum ShardCmd {
    Frames(Job),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

/// An encoded batch plus the submissions waiting on it.
#[derive(Default)]
struct EncodedBatch {
    bytes: Bytes,
    dones: Vec<oneshot::Sender<io::Result<()>>>,
    flushes: Vec<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

/// Serializes frames of many sessions onto one physical write half.
pub struct ShardedWriter {
    shards: [mpsc::Sender<ShardCmd>; SHARDS],
}

impl ShardedWriter {
    /// Starts the shard encoders and the physical writer for `half`.
    pub fn spawn(half: WriteHalf<BoxedStream>) -> Self {
        let (encoded_tx, encoded_rx) = mpsc::channel(WRITER_QUEUE);
        let shards = std::array::from_fn(|_| {
            let (tx, rx) = mpsc::channel(SHARD_QUEUE);
            tokio::spawn(run_shard(rx, encoded_tx.clone()));
            tx
        });
        tokio::spawn(run_writer(half, encoded_rx));
        Self { shards }
    }
}

fn push_cmd(cmd: ShardCmd, frames: &mut Vec<OutFrame>, batch: &mut EncodedBatch) {
    match cmd {
        ShardCmd::Frames(job) => {
            frames.extend(job.frames);
            batch.dones.push(job.done);
        }
        ShardCmd::Flush(done) => batch.flushes.push(done),
        ShardCmd::Close(done) => batch.close = Some(done),
    }
}

/// Coalesces queued frames into one buffer per turn and hands it to the writer.
async fn run_shard(mut rx: mpsc::Receiver<ShardCmd>, encoded: mpsc::Sender<EncodedBatch>) {
    let mut scratch = BytesMut::with_capacity(16 * 1024);
    while let Some(first) = rx.recv().await {
        let mut batch = EncodedBatch::default();
        let mut frames: Vec<OutFrame> = Vec::new();
        push_cmd(first, &mut frames, &mut batch);
        while frames.len() < FRAMES_PER_BATCH {
            match rx.try_recv() {
                Ok(cmd) => push_cmd(cmd, &mut frames, &mut batch),
                Err(_) => break,
            }
        }
        scratch.clear();
        let mut encode_error = None;
        for frame in &frames {
            if let Err(err) = encode_out_frame(&mut scratch, frame) {
                encode_error = Some(err);
                break;
            }
        }
        if let Some(err) = encode_error {
            // A frame that cannot be encoded fails its whole batch: the
            // encoded bytes are dropped rather than written half-formed.
            for done in batch.dones.drain(..) {
                let _ = done.send(Err(io::Error::new(err.kind(), err.to_string())));
            }
            for done in batch.flushes.drain(..) {
                let _ = done.send(Err(io::Error::new(err.kind(), err.to_string())));
            }
            if let Some(done) = batch.close.take() {
                let _ = done.send(());
            }
            break;
        }
        batch.bytes = scratch.split().freeze();
        let closing = batch.close.is_some();
        if encoded.send(batch).await.is_err() || closing {
            break;
        }
    }
}

/// Owns the physical half: one `write_all` (and flush) per encoded batch.
async fn run_writer(mut half: WriteHalf<BoxedStream>, mut rx: mpsc::Receiver<EncodedBatch>) {
    while let Some(batch) = rx.recv().await {
        let mut result = half.write_all(&batch.bytes).await;
        if result.is_ok() {
            result = half.flush().await;
        }
        match &result {
            Ok(()) => {
                for done in batch.dones {
                    let _ = done.send(Ok(()));
                }
            }
            Err(err) => {
                let kind = err.kind();
                let message = err.to_string();
                for done in batch.dones {
                    let _ = done.send(Err(io::Error::new(kind, message.clone())));
                }
            }
        }
        if result.is_err() {
            break;
        }
        for done in batch.flushes {
            let _ = done.send(Ok(()));
        }
        if let Some(done) = batch.close {
            let _ = half.shutdown().await;
            let _ = done.send(());
            break;
        }
    }
}

impl MuxWriter for ShardedWriter {
    async fn write(&self, frames: &[OutFrame]) -> io::Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        // One session (the common case) always maps to one shard: skip the
        // per-shard grouping vectors and their frame clones.
        if frames
            .iter()
            .all(|frame| frame.session == frames[0].session)
        {
            let shard = usize::from(frames[0].session) % SHARDS;
            let (done, rx) = oneshot::channel();
            self.shards[shard]
                .send(ShardCmd::Frames(Job {
                    frames: frames.to_vec(),
                    done,
                }))
                .await
                .map_err(|_| closed_error())?;
            return rx.await.unwrap_or_else(|_| Err(closed_error()));
        }
        // A batch may mix sessions (the trailer of one stream plus the first
        // frame of another). Frames are grouped per shard, keeping their
        // relative order inside each group, so a frame never travels through
        // another session's shard and overtakes a later frame of its own
        // session.
        let mut groups: [Vec<OutFrame>; SHARDS] = std::array::from_fn(|_| Vec::new());
        for frame in frames {
            groups[usize::from(frame.session) % SHARDS].push(frame.clone());
        }
        let mut waiting = Vec::new();
        for (shard, frames) in groups.into_iter().enumerate() {
            if frames.is_empty() {
                continue;
            }
            let (done, rx) = oneshot::channel();
            self.shards[shard]
                .send(ShardCmd::Frames(Job { frames, done }))
                .await
                .map_err(|_| closed_error())?;
            waiting.push(rx);
        }
        collect(waiting).await
    }

    async fn flush(&self) -> io::Result<()> {
        // A barrier needs a flush marker in *every* shard: a frame queued in
        // shard 3 before this call must be written before the future resolves,
        // and each shard's queue is FIFO.
        let mut waiting = Vec::new();
        for shard in &self.shards {
            let (done, rx) = oneshot::channel();
            shard
                .send(ShardCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            waiting.push(rx);
        }
        collect(waiting).await
    }

    async fn close(&self) {
        let (done, rx) = oneshot::channel();
        if self.shards[0].send(ShardCmd::Close(done)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "mux writer closed")
}

/// Waits for every completion and keeps the first error.
async fn collect(waiting: Vec<oneshot::Receiver<io::Result<()>>>) -> io::Result<()> {
    let mut first_error = None;
    for rx in waiting {
        match rx.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => first_error = first_error.or(Some(err)),
            Err(_) => first_error = first_error.or_else(|| Some(closed_error())),
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Appends one complete [`OutFrame`].
pub(crate) fn encode_out_frame(out: &mut BytesMut, frame: &OutFrame) -> io::Result<()> {
    encode_frame(
        out,
        frame.session,
        frame.status,
        frame.option,
        frame.target.as_ref(),
        &frame.payload,
    )
}

/// Appends one complete frame.
///
/// Fails with [`io::ErrorKind::InvalidInput`] when the payload does not fit
/// the u16 length field, leaving `out` untouched: a truncated length would
/// desynchronize the peer's parser from the bytes that follow.
pub(crate) fn encode_frame(
    out: &mut BytesMut,
    session_id: u16,
    status: u8,
    option: u8,
    target: Option<&FrameTarget>,
    payload: &[u8],
) -> io::Result<()> {
    let payload_len = if option & OPTION_DATA != 0 {
        u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "mux frame payload is {} bytes, the length field holds at most {}",
                    payload.len(),
                    u16::MAX
                ),
            )
        })?
    } else {
        0
    };
    // Write the metadata in place and patch its length afterwards: a separate
    // `BytesMut` per frame was one heap allocation on every packet.
    let len_at = out.len();
    out.put_u16(0);
    let meta_at = out.len();
    out.put_u16(session_id);
    out.put_u8(status);
    out.put_u8(option);
    if let Some(target) = target {
        out.put_u8(target.network);
        if let Err(err) = write_address_port(out, &target.address, target.port) {
            // Same contract as the payload check above: a rejected frame
            // leaves `out` exactly as it was.
            out.truncate(len_at);
            return Err(err);
        }
        if let Some(global_id) = target.global_id {
            out.put_slice(&global_id);
        }
    }
    let meta_len = (out.len() - meta_at) as u16;
    out[len_at..meta_at].copy_from_slice(&meta_len.to_be_bytes());
    if option & OPTION_DATA != 0 {
        out.put_u16(payload_len);
        out.put_slice(payload);
    }
    Ok(())
}

/// Writes `port:u16 BE | addr_type:u8 | addr`, the order Xray uses for mux
/// frames (and the VLESS header).
///
/// Fails with [`io::ErrorKind::InvalidInput`] for a domain the one-byte length
/// field cannot carry (empty or longer than 255 bytes): `domain.len() as u8`
/// would truncate the length while the bytes themselves still go out, and the
/// peer's parser would desynchronize on every following frame.
fn write_address_port(out: &mut BytesMut, address: &VlessAddress, port: u16) -> io::Result<()> {
    out.put_u16(port);
    match address {
        VlessAddress::Ipv4(address) => {
            out.put_u8(1);
            out.put_slice(&address.octets());
        }
        VlessAddress::Ipv6(address) => {
            out.put_u8(3);
            out.put_slice(&address.octets());
        }
        VlessAddress::Domain(domain) => {
            let len = u8::try_from(domain.len())
                .ok()
                .filter(|len| *len > 0)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "mux target domain is {} bytes, the address field carries 1..=255",
                            domain.len()
                        ),
                    )
                })?;
            out.put_u8(2);
            out.put_u8(len);
            out.put_slice(domain.as_bytes());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn data(session: u16, payload: &'static [u8]) -> OutFrame {
        OutFrame::data(session, Bytes::from_static(payload))
    }

    /// Four raw shard queues instead of the spawned pipeline, so the tests
    /// observe exactly what each shard is asked to do.
    fn raw_writer() -> (ShardedWriter, [mpsc::Receiver<ShardCmd>; SHARDS]) {
        let (senders, receivers): (Vec<_>, Vec<_>) =
            (0..SHARDS).map(|_| mpsc::channel(SHARD_QUEUE)).unzip();
        (
            ShardedWriter {
                shards: senders.try_into().expect("four shards"),
            },
            receivers.try_into().expect("four shards"),
        )
    }

    #[tokio::test]
    async fn mixed_batch_keeps_every_session_on_its_own_shard() {
        let (writer, mut shards) = raw_writer();
        let task = tokio::spawn(async move {
            // Session 1 and 3 interleaved in one submission: each session's
            // frames must keep their order and never travel through the
            // other session's shard.
            writer
                .write(&[data(1, b"a"), data(3, b"x"), data(1, b"b"), data(3, b"y")])
                .await
        });

        let ShardCmd::Frames(job) = shards[1].recv().await.expect("shard 1") else {
            panic!("shard 1 expected a frame job");
        };
        let payloads: Vec<_> = job.frames.iter().map(|f| f.payload.clone()).collect();
        assert_eq!(
            payloads,
            [Bytes::from_static(b"a"), Bytes::from_static(b"b")]
        );
        job.done.send(Ok(())).expect("done");

        let ShardCmd::Frames(job) = shards[3].recv().await.expect("shard 3") else {
            panic!("shard 3 expected a frame job");
        };
        let payloads: Vec<_> = job.frames.iter().map(|f| f.payload.clone()).collect();
        assert_eq!(
            payloads,
            [Bytes::from_static(b"x"), Bytes::from_static(b"y")]
        );
        job.done.send(Ok(())).expect("done");

        task.await.expect("write task").expect("write");
    }

    #[tokio::test]
    async fn flush_is_a_barrier_for_every_shard() {
        let (writer, mut shards) = raw_writer();
        let task = tokio::spawn(async move { writer.flush().await });
        for (index, shard) in shards.iter_mut().enumerate() {
            let cmd = tokio::time::timeout(Duration::from_secs(1), shard.recv())
                .await
                .unwrap_or_else(|_| panic!("flush never reached shard {index}"))
                .expect("shard alive");
            let ShardCmd::Flush(done) = cmd else {
                panic!("shard {index} expected a flush command");
            };
            done.send(Ok(())).expect("flush ack");
        }
        task.await.expect("flush task").expect("flush");
    }

    #[test]
    fn encode_frame_rejects_a_payload_that_does_not_fit_u16() {
        let mut out = BytesMut::new();
        let oversized = vec![7u8; usize::from(u16::MAX) + 1];
        let err = encode_frame(&mut out, 1, STATUS_KEEP, OPTION_DATA, None, &oversized)
            .expect_err("payload above u16::MAX must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            out.is_empty(),
            "nothing may be written for a rejected frame"
        );

        // The largest representable payload still encodes, with its exact
        // length in the header.
        let max = vec![7u8; usize::from(u16::MAX)];
        encode_frame(&mut out, 1, STATUS_KEEP, OPTION_DATA, None, &max).expect("65535 fits");
        assert_eq!(&out[..6], &[0, 4, 0, 1, 2, 1]);
        assert_eq!(&out[6..8], &[0xff, 0xff]);
        assert_eq!(out.len(), 8 + max.len());
    }

    fn target(address: VlessAddress) -> FrameTarget {
        FrameTarget {
            address,
            port: 443,
            network: NETWORK_TCP,
            global_id: None,
        }
    }

    #[test]
    fn encode_frame_rejects_a_domain_that_does_not_fit_the_length_field() {
        for domain in [String::new(), "a".repeat(256)] {
            let mut out = BytesMut::new();
            let err = encode_frame(
                &mut out,
                1,
                STATUS_NEW,
                0,
                Some(&target(VlessAddress::Domain(domain.into()))),
                &[],
            )
            .expect_err("a domain outside 1..=255 must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(
                out.is_empty(),
                "nothing may be written for a rejected frame"
            );
        }
    }

    #[test]
    fn encode_frame_carries_a_255_byte_domain_exactly() {
        let domain = "a".repeat(255);
        let mut out = BytesMut::new();
        encode_frame(
            &mut out,
            1,
            STATUS_NEW,
            0,
            Some(&target(VlessAddress::Domain(domain.clone().into()))),
            &[],
        )
        .expect("255 fits");

        // meta_len | session | status | option | network | port | type | len | domain
        let meta_len = 4 + 1 + 2 + 2 + domain.len();
        assert_eq!(&out[..2], &u16::try_from(meta_len).unwrap().to_be_bytes());
        assert_eq!(&out[2..6], &[0, 1, STATUS_NEW, 0]);
        assert_eq!(out[6], NETWORK_TCP);
        assert_eq!(&out[7..9], &443u16.to_be_bytes());
        assert_eq!(out[9], 2, "domain address type");
        assert_eq!(out[10], 255, "length is exact, not truncated");
        assert_eq!(&out[11..], domain.as_bytes());
        assert_eq!(out.len(), 2 + meta_len);
    }
}
