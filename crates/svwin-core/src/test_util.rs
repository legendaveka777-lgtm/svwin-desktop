//! Shared test doubles for the waker-ownership tests (T322).
//!
//! [`GatedStream`] models a socket with one waker slot per direction: it
//! accepts a bounded number of write bytes, then parks the writer, recording
//! the waker it was polled with. The read side yields a canned response only
//! after the writer signalled completion. A read path that drains the write
//! side with its own waker overwrites the writer's registration and the
//! writer never wakes: the split-half tests then time out.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct GateState {
    accepted: usize,
    limit: usize,
    response: VecDeque<u8>,
    writer_done: bool,
    write_waker: Option<Waker>,
    read_waker: Option<Waker>,
    write_polls: usize,
}

/// Inner stream with a bounded write side and a gated read side.
#[derive(Clone)]
pub(crate) struct GatedStream {
    state: Arc<Mutex<GateState>>,
}

impl GatedStream {
    /// Accepts at most `limit` write bytes before pending. `response` is
    /// handed to the reader once [`Self::writer_done`] was called.
    pub(crate) fn new(limit: usize, response: Vec<u8>) -> Self {
        Self {
            state: Arc::new(Mutex::new(GateState {
                accepted: 0,
                limit,
                response: response.into(),
                writer_done: false,
                write_waker: None,
                read_waker: None,
                write_polls: 0,
            })),
        }
    }

    /// Lets the write side accept everything and wakes the parked writer.
    pub(crate) fn open(&self) {
        let waker = {
            let mut gate = self.state.lock().expect("gate");
            gate.limit = usize::MAX;
            gate.write_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Releases the response and wakes the parked reader.
    pub(crate) fn writer_done(&self) {
        let waker = {
            let mut gate = self.state.lock().expect("gate");
            gate.writer_done = true;
            gate.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn accepted(&self) -> usize {
        self.state.lock().expect("gate").accepted
    }

    pub(crate) fn limit(&self) -> usize {
        self.state.lock().expect("gate").limit
    }

    pub(crate) fn write_polls(&self) -> usize {
        self.state.lock().expect("gate").write_polls
    }

    pub(crate) fn write_waker(&self) -> Option<Waker> {
        self.state.lock().expect("gate").write_waker.clone()
    }

    pub(crate) fn read_waker(&self) -> Option<Waker> {
        self.state.lock().expect("gate").read_waker.clone()
    }
}

impl AsyncWrite for GatedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut gate = self.state.lock().expect("gate");
        gate.write_polls += 1;
        gate.write_waker = Some(cx.waker().clone());
        if gate.accepted >= gate.limit {
            return Poll::Pending;
        }
        let take = buf.len().min(gate.limit - gate.accepted);
        gate.accepted += take;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for GatedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut gate = self.state.lock().expect("gate");
        if !gate.writer_done {
            gate.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if gate.response.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let take = buf.remaining().min(gate.response.len());
        for _ in 0..take {
            let byte = gate.response.pop_front().expect("checked length");
            buf.put_slice(&[byte]);
        }
        Poll::Ready(Ok(()))
    }
}

/// Polls `condition` until it holds, failing after five seconds.
pub(crate) async fn wait_until(mut condition: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Wraps a write half and records when a poll returned `Pending`, so a test
/// knows the writer task is really parked before it pokes the waker slots.
pub(crate) struct ParkProbe<W> {
    inner: W,
    parked: Arc<std::sync::atomic::AtomicBool>,
}

impl<W> ParkProbe<W> {
    pub(crate) fn new(inner: W) -> (Self, Arc<std::sync::atomic::AtomicBool>) {
        let parked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Self {
                inner,
                parked: Arc::clone(&parked),
            },
            parked,
        )
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ParkProbe<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.parked
            .store(matches!(polled, Poll::Pending), Ordering::SeqCst);
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
