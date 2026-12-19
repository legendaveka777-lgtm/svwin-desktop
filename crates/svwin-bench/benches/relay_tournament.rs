//! Турнир структур relay (T171): 40 вариантов цикла перекачки байт.
//!
//! Отличие вариантов - не размер буфера и не константа, а структура кода:
//! состояние на направление против двух futures, один общий цикл против
//! `join!`/двух задач, фиксированный буфер против `BytesMut`/кольца/цепочки
//! блоков, немедленный flush против ленивого/батчевого, копирование против
//! передачи владения, backpressure через канал против общего буфера.
//!
//! Стенд: две `duplex`-пары (клиент ↔ relay ↔ echo) в одном процессе.
//! Сеть, syscall'ы и TLS исключены - меряется только цикл relay. Каждый
//! вариант проходит проверку содержимого и полузакрытия в обе стороны;
//! для каждого печатаются детерминированные счётчики poll'ов (read/write/
//! flush/shutdown) и байты, затем MiB/s и CPU из `/proc/self/schedstat`.
//!
//! Запуск (release, иначе числа бессмысленны):
//! `cargo bench -p svwin-bench --bench relay_tournament -- --iters 2000`
//! `--only v04` оставляет один вариант, `--verify` - только проверки.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf, ReadHalf,
    WriteHalf, duplex, split,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

const CHUNK: usize = 64 * 1024;
const DUPLEX_CAP: usize = 1024 * 1024;
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(1);
const ROUND_TIMEOUT: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------------------
// Счётчики poll'ов
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Counters {
    read_polls: AtomicU64,
    read_ready: AtomicU64,
    read_bytes: AtomicU64,
    write_polls: AtomicU64,
    write_ready: AtomicU64,
    write_bytes: AtomicU64,
    flush_polls: AtomicU64,
    shutdown_polls: AtomicU64,
}

impl Counters {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn reset(&self) {
        for counter in [
            &self.read_polls,
            &self.read_ready,
            &self.read_bytes,
            &self.write_polls,
            &self.write_ready,
            &self.write_bytes,
            &self.flush_polls,
            &self.shutdown_polls,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> [u64; 8] {
        [
            self.read_polls.load(Ordering::Relaxed),
            self.read_ready.load(Ordering::Relaxed),
            self.read_bytes.load(Ordering::Relaxed),
            self.write_polls.load(Ordering::Relaxed),
            self.write_ready.load(Ordering::Relaxed),
            self.write_bytes.load(Ordering::Relaxed),
            self.flush_polls.load(Ordering::Relaxed),
            self.shutdown_polls.load(Ordering::Relaxed),
        ]
    }
}

/// Поток, считающий, сколько раз relay его опрашивал и сколько байт прошло.
struct Counted<S> {
    inner: S,
    counters: Arc<Counters>,
}

impl<S> Counted<S> {
    fn new(inner: S, counters: Arc<Counters>) -> Self {
        Self { inner, counters }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.counters.read_polls.fetch_add(1, Ordering::Relaxed);
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled {
            this.counters.read_ready.fetch_add(1, Ordering::Relaxed);
            this.counters
                .read_bytes
                .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.counters.write_polls.fetch_add(1, Ordering::Relaxed);
        let polled = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = polled {
            this.counters.write_ready.fetch_add(1, Ordering::Relaxed);
            this.counters
                .write_bytes
                .fetch_add(written as u64, Ordering::Relaxed);
        }
        polled
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.counters.write_polls.fetch_add(1, Ordering::Relaxed);
        let polled = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(written)) = polled {
            this.counters.write_ready.fetch_add(1, Ordering::Relaxed);
            this.counters
                .write_bytes
                .fetch_add(written as u64, Ordering::Relaxed);
        }
        polled
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.counters.flush_polls.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.counters.shutdown_polls.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

type Stream = Counted<DuplexStream>;
type RelayResult = io::Result<(u64, u64)>;
type RelayFuture = Pin<Box<dyn Future<Output = RelayResult> + Send>>;

struct Variant {
    id: &'static str,
    family: &'static str,
    note: &'static str,
    run: fn(Stream, Stream) -> RelayFuture,
}

// ---------------------------------------------------------------------------
// Общие примитивы
// ---------------------------------------------------------------------------

/// Один `poll_read` без async-обёртки: нужен, чтобы отличить Pending
/// (источник пуст) от готового чтения и закончить батч.
fn poll_read_once<R: AsyncRead + Unpin>(
    source: &mut R,
    buf: &mut [u8],
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>> {
    let mut read_buf = ReadBuf::new(buf);
    match Pin::new(source).poll_read(cx, &mut read_buf) {
        Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
    }
}

/// Состояние одного направления: чтение → запись → flush → shutdown.
struct Sm {
    buf: Vec<u8>,
    filled: usize,
    written: usize,
    copied: u64,
    phase: Phase,
    flush_each: bool,
    chunks_since_flush: u32,
    flush_window: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reading,
    Writing,
    Flushing,
    ShuttingDown,
    Done,
}

impl Sm {
    fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0; capacity],
            filled: 0,
            written: 0,
            copied: 0,
            phase: Phase::Reading,
            flush_each: true,
            chunks_since_flush: 0,
            flush_window: 1,
        }
    }

    fn done(&self) -> bool {
        self.phase == Phase::Done
    }

    fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut R,
        sink: &mut W,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.phase {
                Phase::Reading => {
                    let mut read_buf = ReadBuf::new(&mut self.buf);
                    match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            self.filled = read_buf.filled().len();
                            if self.filled == 0 {
                                self.phase = Phase::ShuttingDown;
                            } else {
                                self.written = 0;
                                self.phase = Phase::Writing;
                            }
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Phase::Writing => {
                    match Pin::new(&mut *sink).poll_write(cx, &self.buf[self.written..self.filled])
                    {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        Poll::Ready(Ok(written)) => {
                            self.written += written;
                            self.copied += written as u64;
                            if self.written == self.filled {
                                self.chunks_since_flush += 1;
                                if self.flush_each && self.chunks_since_flush >= self.flush_window {
                                    self.chunks_since_flush = 0;
                                    self.phase = Phase::Flushing;
                                } else {
                                    self.phase = Phase::Reading;
                                }
                            }
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Phase::Flushing => match Pin::new(&mut *sink).poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.phase = Phase::Reading,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
                Phase::ShuttingDown => match Pin::new(&mut *sink).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => self.phase = Phase::Done,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
                Phase::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// Одно соединение: два Sm в одном `poll_fn` (структура текущего master).
fn relay_state_machine(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        let mut up = Sm::new(CHUNK);
        let mut down = Sm::new(CHUNK);
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done() && down.done() {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

/// Один `async fn` на направление; два futures в одной задаче.
async fn pump_basic(mut source: ReadHalf<Stream>, mut sink: WriteHalf<Stream>) -> io::Result<u64> {
    let mut buf = vec![0; CHUNK];
    let mut total = 0;
    loop {
        let n = source.read(&mut buf).await?;
        if n == 0 {
            sink.flush().await?;
            sink.shutdown().await?;
            return Ok(total);
        }
        sink.write_all(&buf[..n]).await?;
        sink.flush().await?;
        total += n as u64;
    }
}

async fn pump_no_flush(
    mut source: ReadHalf<Stream>,
    mut sink: WriteHalf<Stream>,
) -> io::Result<u64> {
    let mut buf = vec![0; CHUNK];
    let mut total = 0;
    loop {
        let n = source.read(&mut buf).await?;
        if n == 0 {
            sink.shutdown().await?;
            return Ok(total);
        }
        sink.write_all(&buf[..n]).await?;
        total += n as u64;
    }
}

async fn pump_alloc(mut source: ReadHalf<Stream>, mut sink: WriteHalf<Stream>) -> io::Result<u64> {
    let mut total = 0;
    loop {
        let mut buf = vec![0; CHUNK];
        let n = source.read(&mut buf).await?;
        if n == 0 {
            sink.flush().await?;
            sink.shutdown().await?;
            return Ok(total);
        }
        sink.write_all(&buf[..n]).await?;
        sink.flush().await?;
        total += n as u64;
    }
}

async fn pump_bytes(mut source: ReadHalf<Stream>, mut sink: WriteHalf<Stream>) -> io::Result<u64> {
    let mut buf = BytesMut::with_capacity(CHUNK);
    let mut total = 0;
    loop {
        let n = source.read_buf(&mut buf).await?;
        if n == 0 {
            sink.flush().await?;
            sink.shutdown().await?;
            return Ok(total);
        }
        sink.write_all(&buf.split()).await?;
        sink.flush().await?;
        total += n as u64;
    }
}

/// Читает до заполнения буфера/до EOF, затем одна запись.
async fn pump_fill(mut source: ReadHalf<Stream>, mut sink: WriteHalf<Stream>) -> io::Result<u64> {
    let mut buf = vec![0; CHUNK];
    let mut total = 0;
    loop {
        let mut filled = 0;
        while filled < buf.len() {
            let n = source.read(&mut buf[filled..]).await?;
            if n == 0 {
                if filled > 0 {
                    sink.write_all(&buf[..filled]).await?;
                    total += filled as u64;
                    sink.flush().await?;
                }
                sink.shutdown().await?;
                return Ok(total);
            }
            filled += n;
        }
        sink.write_all(&buf).await?;
        sink.flush().await?;
        total += filled as u64;
    }
}

/// Запускает два направления и ждёт оба.
type PumpFn = fn(
    ReadHalf<Stream>,
    WriteHalf<Stream>,
) -> Pin<Box<dyn Future<Output = io::Result<u64>> + Send>>;

async fn join_pumps(a: Stream, b: Stream, pump: PumpFn) -> RelayResult {
    let (a_read, a_write) = split(a);
    let (b_read, b_write) = split(b);
    let up = pump(b_read, a_write);
    let down = pump(a_read, b_write);
    let (down, up) = tokio::join!(down, up);
    Ok((up?, down?))
}

/// Один батчевый state machine: читает, пока источник не станет Pending или
/// буфер не заполнится, затем пишет накопленное одним вызовом.
struct BatchSm {
    buf: Vec<u8>,
    filled: usize,
    written: usize,
    copied: u64,
    phase: BatchPhase,
}

#[derive(Clone, Copy)]
enum BatchPhase {
    Filling,
    Writing,
    Flushing,
    ShuttingDown,
    Done,
}

impl BatchSm {
    fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0; capacity],
            filled: 0,
            written: 0,
            copied: 0,
            phase: BatchPhase::Filling,
        }
    }

    fn done(&self) -> bool {
        matches!(self.phase, BatchPhase::Done)
    }

    fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut R,
        sink: &mut W,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.phase {
                BatchPhase::Filling => {
                    let mut eof = false;
                    while self.filled < self.buf.len() {
                        match poll_read_once(source, &mut self.buf[self.filled..], cx) {
                            Poll::Ready(Ok(0)) => {
                                eof = true;
                                break;
                            }
                            Poll::Ready(Ok(n)) => self.filled += n,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => break,
                        }
                    }
                    if self.filled == 0 {
                        if eof {
                            self.phase = BatchPhase::ShuttingDown;
                            continue;
                        }
                        return Poll::Pending;
                    }
                    self.written = 0;
                    self.phase = BatchPhase::Writing;
                }
                BatchPhase::Writing => {
                    match Pin::new(&mut *sink).poll_write(cx, &self.buf[self.written..self.filled])
                    {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        Poll::Ready(Ok(n)) => {
                            self.written += n;
                            self.copied += n as u64;
                            if self.written == self.filled {
                                self.filled = 0;
                                self.phase = BatchPhase::Flushing;
                            }
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                BatchPhase::Flushing => match Pin::new(&mut *sink).poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.phase = BatchPhase::Filling,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
                BatchPhase::ShuttingDown => match Pin::new(&mut *sink).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => self.phase = BatchPhase::Done,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
                BatchPhase::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

fn relay_batch(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        let mut up = BatchSm::new(CHUNK);
        let mut down = BatchSm::new(CHUNK);
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done() && down.done() {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

// ---------------------------------------------------------------------------
// Варианты 01-10: один poll-цикл, разные состояния/буферы
// ---------------------------------------------------------------------------

fn v01(a: Stream, b: Stream) -> RelayFuture {
    relay_state_machine(a, b)
}

fn v02(a: Stream, b: Stream) -> RelayFuture {
    // Как v01, но Flushing отсутствует: байты уходят в sink и следующий read
    // начинается сразу; flush только перед shutdown.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct NoFlush {
            buf: Vec<u8>,
            filled: usize,
            written: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl NoFlush {
            fn new() -> Self {
                Self {
                    buf: vec![0; CHUNK],
                    filled: 0,
                    written: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            let mut read_buf = ReadBuf::new(&mut self.buf);
                            match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                Poll::Ready(Ok(())) => {
                                    self.filled = read_buf.filled().len();
                                    if self.filled == 0 {
                                        self.phase = 2;
                                    } else {
                                        self.written = 0;
                                        self.phase = 1;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        1 => match Pin::new(&mut *sink)
                            .poll_write(cx, &self.buf[self.written..self.filled])
                        {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                            }
                            Poll::Ready(Ok(n)) => {
                                self.written += n;
                                self.copied += n as u64;
                                if self.written == self.filled {
                                    self.phase = 0;
                                }
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 3,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = NoFlush::new();
        let mut down = NoFlush::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v03(a: Stream, b: Stream) -> RelayFuture {
    // Ленивый flush: после записи блок сразу читается дальше; flush
    // выполняется, только когда источник отдал Pending (данные больше не
    // копятся), либо перед shutdown.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Lazy {
            buf: Vec<u8>,
            filled: usize,
            written: usize,
            copied: u64,
            phase: u8,
            need_flush: bool,
            done: bool,
        }
        impl Lazy {
            fn new() -> Self {
                Self {
                    buf: vec![0; CHUNK],
                    filled: 0,
                    written: 0,
                    copied: 0,
                    phase: 0,
                    need_flush: false,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            if self.need_flush {
                                match Pin::new(&mut *sink).poll_flush(cx) {
                                    Poll::Ready(Ok(())) => self.need_flush = false,
                                    Poll::Ready(Err(error)) => {
                                        return Poll::Ready(Err(error));
                                    }
                                    Poll::Pending => return Poll::Pending,
                                }
                            }
                            let mut read_buf = ReadBuf::new(&mut self.buf);
                            match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                Poll::Ready(Ok(())) => {
                                    self.filled = read_buf.filled().len();
                                    if self.filled == 0 {
                                        self.phase = 1;
                                    } else {
                                        self.written = 0;
                                        self.phase = 2;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        1 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 3,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink)
                            .poll_write(cx, &self.buf[self.written..self.filled])
                        {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                            }
                            Poll::Ready(Ok(n)) => {
                                self.written += n;
                                self.copied += n as u64;
                                if self.written == self.filled {
                                    self.need_flush = true;
                                    self.phase = 0;
                                }
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Lazy::new();
        let mut down = Lazy::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v04(a: Stream, b: Stream) -> RelayFuture {
    relay_batch(a, b)
}

fn v05(a: Stream, b: Stream) -> RelayFuture {
    // Цепочка блоков без склейки: до 4 чтений складываются в Vec<Vec<u8>>,
    // уходят одним poll_write_vectored.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Chain {
            chunks: Vec<Vec<u8>>,
            index: usize,
            offset: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl Chain {
            fn new() -> Self {
                Self {
                    chunks: Vec::with_capacity(4),
                    index: 0,
                    offset: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            let mut eof = false;
                            while self.chunks.len() < 4 {
                                let mut buffer = vec![0; CHUNK / 4];
                                match poll_read_once(source, &mut buffer, cx) {
                                    Poll::Ready(Ok(0)) => {
                                        eof = true;
                                        break;
                                    }
                                    Poll::Ready(Ok(n)) => {
                                        buffer.truncate(n);
                                        self.chunks.push(buffer);
                                    }
                                    Poll::Ready(Err(error)) => {
                                        return Poll::Ready(Err(error));
                                    }
                                    Poll::Pending => break,
                                }
                            }
                            if self.chunks.is_empty() {
                                if eof {
                                    self.phase = 3;
                                    continue;
                                }
                                return Poll::Pending;
                            }
                            self.index = 0;
                            self.offset = 0;
                            self.phase = 1;
                        }
                        1 => {
                            let slices: Vec<IoSlice<'_>> = self.chunks[self.index..]
                                .iter()
                                .enumerate()
                                .map(|(position, chunk)| {
                                    let start = if position == 0 { self.offset } else { 0 };
                                    IoSlice::new(&chunk[start..])
                                })
                                .collect();
                            match Pin::new(&mut *sink).poll_write_vectored(cx, &slices) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(mut n)) => {
                                    self.copied += n as u64;
                                    while n > 0 && self.index < self.chunks.len() {
                                        let left = self.chunks[self.index].len() - self.offset;
                                        if n >= left {
                                            n -= left;
                                            self.index += 1;
                                            self.offset = 0;
                                        } else {
                                            self.offset += n;
                                            n = 0;
                                        }
                                    }
                                    if self.index == self.chunks.len() {
                                        self.chunks.clear();
                                        self.phase = 2;
                                    }
                                }
                                Poll::Ready(Err(error)) => {
                                    return Poll::Ready(Err(error));
                                }
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Chain::new();
        let mut down = Chain::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v06(a: Stream, b: Stream) -> RelayFuture {
    // Кольцевой буфер на направление: чтение в хвост, запись из головы;
    // при переходе через границу буфера два poll_write вместо склейки.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Ring {
            buf: Vec<u8>,
            head: usize,
            len: usize,
            copied: u64,
            phase: u8,
            eof: bool,
            done: bool,
        }
        impl Ring {
            fn new() -> Self {
                Self {
                    buf: vec![0; CHUNK],
                    head: 0,
                    len: 0,
                    copied: 0,
                    phase: 0,
                    eof: false,
                    done: false,
                }
            }

            fn spare(&mut self) -> (&mut [u8], bool) {
                let tail = (self.head + self.len) % self.buf.len();
                let free = self.buf.len() - self.len;
                if tail + free <= self.buf.len() {
                    (&mut self.buf[tail..tail + free], false)
                } else {
                    (&mut self.buf[tail..], true)
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            if self.len == self.buf.len() {
                                self.phase = 1;
                                continue;
                            }
                            let (spare, wrapped) = self.spare();
                            match poll_read_once(source, spare, cx) {
                                Poll::Ready(Ok(0)) => {
                                    self.eof = true;
                                    self.phase = if self.len > 0 { 1 } else { 2 };
                                }
                                Poll::Ready(Ok(n)) => {
                                    self.len += n;
                                    if wrapped {
                                        self.phase = 1;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => {
                                    if self.len == 0 {
                                        return Poll::Pending;
                                    }
                                    self.phase = 1;
                                }
                            }
                        }
                        1 => {
                            let first_len = self.buf.len() - self.head;
                            let first = &self.buf[self.head..self.head + first_len.min(self.len)];
                            match Pin::new(&mut *sink).poll_write(cx, first) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(n)) => {
                                    self.head = (self.head + n) % self.buf.len();
                                    self.len -= n;
                                    self.copied += n as u64;
                                    if self.len == 0 {
                                        self.phase = if self.eof { 2 } else { 0 };
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 3,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Ring::new();
        let mut down = Ring::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v07(a: Stream, b: Stream) -> RelayFuture {
    // Один общий буфер на оба направления: пока направление владеет
    // буфером (пишет), второе не читает. Меньше памяти, но направления
    // сериализуются - экспериментальная проверка цены экономии.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        let mut buffer = vec![0; CHUNK];
        let mut state = [0u8; 2];
        let mut filled = [0usize; 2];
        let mut written = [0usize; 2];
        let mut copied = [0u64; 2];
        std::future::poll_fn(|cx| {
            for index in 0..2 {
                let (source, sink): (&mut Stream, &mut Stream) = if index == 0 {
                    (&mut a, &mut b)
                } else {
                    (&mut b, &mut a)
                };
                loop {
                    match state[index] {
                        0 => {
                            let mut read_buf = ReadBuf::new(&mut buffer);
                            match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                Poll::Ready(Ok(())) => {
                                    filled[index] = read_buf.filled().len();
                                    if filled[index] == 0 {
                                        state[index] = 2;
                                    } else {
                                        written[index] = 0;
                                        state[index] = 1;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => break,
                            }
                        }
                        1 => match Pin::new(&mut *sink)
                            .poll_write(cx, &buffer[written[index]..filled[index]])
                        {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                            }
                            Poll::Ready(Ok(n)) => {
                                written[index] += n;
                                copied[index] += n as u64;
                                if written[index] == filled[index] {
                                    state[index] = 3;
                                }
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => break,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => state[index] = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => break,
                        },
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => state[index] = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => break,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => state[index] = 5,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => break,
                        },
                    }
                    if state[index] == 5 {
                        break;
                    }
                }
            }
            if state[0] == 5 && state[1] == 5 {
                return Poll::Ready(Ok((copied[0], copied[1])));
            }
            Poll::Pending
        })
        .await
    })
}

fn v08(a: Stream, b: Stream) -> RelayFuture {
    // Двойная буферизация: два буфера на направление чередуются, чтобы
    // следующий read не затирал блок, который ещё пишется/флашится.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Double {
            buffers: [Vec<u8>; 2],
            active: usize,
            filled: usize,
            written: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl Double {
            fn new() -> Self {
                Self {
                    buffers: [vec![0; CHUNK], vec![0; CHUNK]],
                    active: 0,
                    filled: 0,
                    written: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            let mut read_buf = ReadBuf::new(&mut self.buffers[self.active]);
                            match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                Poll::Ready(Ok(())) => {
                                    self.filled = read_buf.filled().len();
                                    if self.filled == 0 {
                                        self.phase = 2;
                                    } else {
                                        self.written = 0;
                                        self.phase = 1;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        1 => {
                            match Pin::new(&mut *sink).poll_write(
                                cx,
                                &self.buffers[self.active][self.written..self.filled],
                            ) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(n)) => {
                                    self.written += n;
                                    self.copied += n as u64;
                                    if self.written == self.filled {
                                        self.phase = 3;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => {
                                self.active ^= 1;
                                self.phase = 0;
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Double::new();
        let mut down = Double::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v09(a: Stream, b: Stream) -> RelayFuture {
    // Явный pipeline: пока предыдущий блок пишется/флашится, следующий
    // читается во второй буфер. В одном poll сначала двигается запись,
    // затем чтение - read-ahead без отдельной задачи.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Pipeline {
            filling: Vec<u8>,
            filling_len: usize,
            flight: Vec<u8>,
            flight_len: usize,
            writing: usize,
            have_flight: bool,
            copied: u64,
            eof: bool,
            done: bool,
        }
        impl Pipeline {
            fn new() -> Self {
                Self {
                    filling: vec![0; CHUNK],
                    filling_len: 0,
                    flight: vec![0; CHUNK],
                    flight_len: 0,
                    writing: 0,
                    have_flight: false,
                    copied: 0,
                    eof: false,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    // 1. Двигаем запись уже начатого блока.
                    if self.have_flight {
                        match Pin::new(&mut *sink)
                            .poll_write(cx, &self.flight[self.writing..self.flight_len])
                        {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                            }
                            Poll::Ready(Ok(n)) => {
                                self.writing += n;
                                self.copied += n as u64;
                                if self.writing == self.flight_len {
                                    match Pin::new(&mut *sink).poll_flush(cx) {
                                        Poll::Ready(Ok(())) => self.have_flight = false,
                                        Poll::Ready(Err(error)) => {
                                            return Poll::Ready(Err(error));
                                        }
                                        Poll::Pending => return Poll::Pending,
                                    }
                                } else {
                                    return Poll::Pending;
                                }
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => {
                                // Пока запись ждёт, можно добрать следующий
                                // блок в отдельный filling-буфер.
                                if self.filling_len == self.filling.len() {
                                    return Poll::Pending;
                                }
                            }
                        }
                    }

                    // 2. Набираем следующий блок в свободный буфер.
                    if !self.eof && self.filling_len < self.filling.len() {
                        let mut read_buf = ReadBuf::new(&mut self.filling[self.filling_len..]);
                        match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                            Poll::Ready(Ok(())) => {
                                let n = read_buf.filled().len();
                                if n == 0 {
                                    self.eof = true;
                                } else {
                                    self.filling_len += n;
                                    continue;
                                }
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => {}
                        }
                    }

                    // 3. Если блок набран полностью (или источник кончился)
                    // и нет блока в полёте - передаём его писателю.
                    if !self.have_flight
                        && (self.filling_len == self.filling.len()
                            || (self.eof && self.filling_len > 0))
                    {
                        std::mem::swap(&mut self.filling, &mut self.flight);
                        self.flight_len = self.filling_len;
                        self.filling_len = 0;
                        self.writing = 0;
                        self.have_flight = true;
                        continue;
                    }

                    if self.eof && !self.have_flight && self.filling_len == 0 {
                        match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
        let mut up = Pipeline::new();
        let mut down = Pipeline::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v10(a: Stream, b: Stream) -> RelayFuture {
    // Окно flush'ей: пишем каждый блок, но flush раз в 4 блока (и перед
    // shutdown). Меньше flush-поллов, дольше данные в буфере писателя.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        let mut up = Sm::new(CHUNK);
        let mut down = Sm::new(CHUNK);
        up.flush_window = 4;
        down.flush_window = 4;
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done() && down.done() {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

// ---------------------------------------------------------------------------
// Варианты 11-20: split/join, задачи и каналы
// ---------------------------------------------------------------------------

fn v11(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(join_pumps(a, b, |r, w| Box::pin(pump_basic(r, w))))
}

fn v12(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(join_pumps(a, b, |r, w| Box::pin(pump_fill(r, w))))
}

fn v13(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(join_pumps(a, b, |r, w| Box::pin(pump_alloc(r, w))))
}

fn v14(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(join_pumps(a, b, |r, w| Box::pin(pump_bytes(r, w))))
}

fn v15(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(join_pumps(a, b, |r, w| Box::pin(pump_no_flush(r, w))))
}

fn v16(a: Stream, b: Stream) -> RelayFuture {
    // Две независимые задачи на split-половинах: чтение и запись каждого
    // направления живут в своей задаче.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up = tokio::spawn(pump_basic(b_read, a_write));
        let down = tokio::spawn(pump_basic(a_read, b_write));
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

async fn reader_vec(mut source: ReadHalf<Stream>, tx: mpsc::Sender<Vec<u8>>) -> io::Result<u64> {
    let mut total = 0;
    loop {
        let mut buf = vec![0; CHUNK];
        let n = source.read(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        buf.truncate(n);
        total += n as u64;
        if tx.send(buf).await.is_err() {
            return Ok(total);
        }
    }
}

async fn writer_vec(
    mut sink: WriteHalf<Stream>,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> io::Result<u64> {
    let mut total = 0;
    while let Some(buf) = rx.recv().await {
        sink.write_all(&buf).await?;
        sink.flush().await?;
        total += buf.len() as u64;
    }
    sink.flush().await?;
    sink.shutdown().await?;
    Ok(total)
}

fn v17(a: Stream, b: Stream) -> RelayFuture {
    // 4 задачи: reader → bounded(mpsc, 4) → writer на каждое направление.
    // Канал даёт backpressure, буферы аллоцируются заново.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let (up_tx, up_rx) = mpsc::channel(4);
        let (down_tx, down_rx) = mpsc::channel(4);
        let up_reader = tokio::spawn(reader_vec(b_read, up_tx));
        let down_reader = tokio::spawn(reader_vec(a_read, down_tx));
        let up_writer = tokio::spawn(writer_vec(a_write, up_rx));
        let down_writer = tokio::spawn(writer_vec(b_write, down_rx));
        let (up_reader, down_reader, up_writer, down_writer) =
            tokio::join!(up_reader, down_reader, up_writer, down_writer);
        let up_bytes = up_reader?? + down_writer??;
        let down_bytes = down_reader?? + up_writer??;
        Ok((up_bytes, down_bytes))
    })
}

async fn reader_bytes(mut source: ReadHalf<Stream>, tx: mpsc::Sender<Bytes>) -> io::Result<u64> {
    let mut buf = BytesMut::with_capacity(CHUNK);
    let mut total = 0;
    loop {
        let n = source.read_buf(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        total += n as u64;
        let chunk = buf.split().freeze();
        if tx.send(chunk).await.is_err() {
            return Ok(total);
        }
    }
}

async fn writer_bytes(
    mut sink: WriteHalf<Stream>,
    mut rx: mpsc::Receiver<Bytes>,
) -> io::Result<u64> {
    let mut total = 0;
    while let Some(chunk) = rx.recv().await {
        sink.write_all(&chunk).await?;
        sink.flush().await?;
        total += chunk.len() as u64;
    }
    sink.flush().await?;
    sink.shutdown().await?;
    Ok(total)
}

fn v18(a: Stream, b: Stream) -> RelayFuture {
    // Передача владения без копии: BytesMut::split().freeze() уходит в
    // writer по bounded-каналу, writer пишет те же байты.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let (up_tx, up_rx) = mpsc::channel(4);
        let (down_tx, down_rx) = mpsc::channel(4);
        let up_reader = tokio::spawn(reader_bytes(b_read, up_tx));
        let down_reader = tokio::spawn(reader_bytes(a_read, down_tx));
        let up_writer = tokio::spawn(writer_bytes(a_write, up_rx));
        let down_writer = tokio::spawn(writer_bytes(b_write, down_rx));
        let (up_reader, down_reader, up_writer, down_writer) =
            tokio::join!(up_reader, down_reader, up_writer, down_writer);
        Ok((up_reader?? + down_writer??, down_reader?? + up_writer??))
    })
}

fn v19(a: Stream, b: Stream) -> RelayFuture {
    // То же, но unbounded-канал: backpressure снят, очередь растёт.
    // Кандидат-антипример, а не production.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let (up_tx, up_rx) = mpsc::unbounded_channel();
        let (down_tx, down_rx) = mpsc::unbounded_channel();
        let up_reader = tokio::spawn(async move {
            let mut source = b_read;
            let mut buf = BytesMut::with_capacity(CHUNK);
            let mut total = 0;
            loop {
                let n = source.read_buf(&mut buf).await?;
                if n == 0 {
                    return Ok::<_, io::Error>(total);
                }
                total += n as u64;
                if up_tx.send(buf.split().freeze()).is_err() {
                    return Ok(total);
                }
            }
        });
        let down_reader = tokio::spawn(async move {
            let mut source = a_read;
            let mut buf = BytesMut::with_capacity(CHUNK);
            let mut total = 0;
            loop {
                let n = source.read_buf(&mut buf).await?;
                if n == 0 {
                    return Ok::<_, io::Error>(total);
                }
                total += n as u64;
                if down_tx.send(buf.split().freeze()).is_err() {
                    return Ok(total);
                }
            }
        });
        let up_writer = tokio::spawn(async move {
            let mut sink = a_write;
            let mut rx = up_rx;
            let mut total = 0;
            while let Some(chunk) = rx.recv().await {
                sink.write_all(&chunk).await?;
                sink.flush().await?;
                total += chunk.len() as u64;
            }
            sink.flush().await?;
            sink.shutdown().await?;
            Ok::<_, io::Error>(total)
        });
        let down_writer = tokio::spawn(async move {
            let mut sink = b_write;
            let mut rx = down_rx;
            let mut total = 0;
            while let Some(chunk) = rx.recv().await {
                sink.write_all(&chunk).await?;
                sink.flush().await?;
                total += chunk.len() as u64;
            }
            sink.flush().await?;
            sink.shutdown().await?;
            Ok::<_, io::Error>(total)
        });
        let (up_reader, down_reader, up_writer, down_writer) =
            tokio::join!(up_reader, down_reader, up_writer, down_writer);
        Ok((up_reader?? + down_writer??, down_reader?? + up_writer??))
    })
}

fn v20(a: Stream, b: Stream) -> RelayFuture {
    // Две задачи + watch: каждая сообщает о полузакрытии, вторая завершает
    // свой drain по сигналу; таймаут полузакрытия взят из policy.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let (up_tx, up_rx) = watch::channel(false);
        let (down_tx, down_rx) = watch::channel(false);
        let up = tokio::spawn(pump_watch(b_read, a_write, up_tx, down_rx));
        let down = tokio::spawn(pump_watch(a_read, b_write, down_tx, up_rx));
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

async fn pump_watch(
    mut source: ReadHalf<Stream>,
    mut sink: WriteHalf<Stream>,
    closed: watch::Sender<bool>,
    mut peer_closed: watch::Receiver<bool>,
) -> io::Result<u64> {
    let mut buf = vec![0; CHUNK];
    let mut total = 0;
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let read = source.read(&mut buf);
        tokio::pin!(read);
        let result = if let Some(at) = deadline {
            tokio::select! {
                biased;
                result = &mut read => result,
                () = tokio::time::sleep_until(at) => {
                    sink.flush().await?;
                    sink.shutdown().await?;
                    return Ok(total);
                }
                changed = peer_closed.changed() => {
                    if changed.is_ok() && *peer_closed.borrow() {
                        deadline = Some(tokio::time::Instant::now() + HALF_CLOSE_GRACE);
                    }
                    continue;
                }
            }
        } else {
            tokio::select! {
                biased;
                result = &mut read => result,
                changed = peer_closed.changed() => {
                    if changed.is_ok() && *peer_closed.borrow() {
                        deadline = Some(tokio::time::Instant::now() + HALF_CLOSE_GRACE);
                    }
                    continue;
                }
            }
        };
        let n = result?;
        if n == 0 {
            let _ = closed.send(true);
            sink.flush().await?;
            sink.shutdown().await?;
            return Ok(total);
        }
        sink.write_all(&buf[..n]).await?;
        sink.flush().await?;
        total += n as u64;
    }
}

// ---------------------------------------------------------------------------
// Варианты 21-28: батчинг, vectored, tokio-примитивы
// ---------------------------------------------------------------------------

fn v21(a: Stream, b: Stream) -> RelayFuture {
    // Два чтения подряд в отдельные буферы, затем одна vectored-запись.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Two {
            first: Vec<u8>,
            second: Vec<u8>,
            first_len: usize,
            second_len: usize,
            index: usize,
            offset: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl Two {
            fn new() -> Self {
                Self {
                    first: vec![0; CHUNK / 2],
                    second: vec![0; CHUNK / 2],
                    first_len: 0,
                    second_len: 0,
                    index: 0,
                    offset: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            self.first_len = 0;
                            self.first_len = match poll_read_once(source, &mut self.first, cx) {
                                Poll::Ready(Ok(n)) => n,
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            };
                            if self.first_len == 0 {
                                self.phase = 2;
                                continue;
                            }
                            self.second_len = match poll_read_once(source, &mut self.second, cx) {
                                Poll::Ready(Ok(n)) => n,
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => 0,
                            };
                            self.index = 0;
                            self.offset = 0;
                            self.phase = 1;
                        }
                        1 => {
                            let slices = [
                                IoSlice::new(&self.first[self.offset..self.first_len]),
                                IoSlice::new(&self.second[..self.second_len]),
                            ];
                            let count = if self.index == 0 { 2 } else { 1 };
                            let start = if self.index == 0 { 0 } else { 1 };
                            match Pin::new(&mut *sink)
                                .poll_write_vectored(cx, &slices[start..start + count])
                            {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(mut n)) => {
                                    self.copied += n as u64;
                                    while n > 0 {
                                        let len = if self.index == 0 {
                                            self.first_len - self.offset
                                        } else {
                                            self.second_len
                                        };
                                        if n >= len {
                                            n -= len;
                                            self.index += 1;
                                            self.offset = 0;
                                            if self.index == 2 {
                                                break;
                                            }
                                        } else {
                                            self.offset += n;
                                            n = 0;
                                        }
                                    }
                                    if self.index == 2 || (self.index == 1 && self.second_len == 0)
                                    {
                                        self.phase = 3;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Two::new();
        let mut down = Two::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v22(a: Stream, b: Stream) -> RelayFuture {
    // До 8 чтений в отдельные буферы, затем одна writev с 8 iovec.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Eight {
            bufs: Vec<Vec<u8>>,
            lens: [usize; 8],
            count: usize,
            index: usize,
            offset: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl Eight {
            fn new() -> Self {
                Self {
                    bufs: (0..8).map(|_| vec![0; CHUNK / 8]).collect(),
                    lens: [0; 8],
                    count: 0,
                    index: 0,
                    offset: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            self.count = 0;
                            let mut eof = false;
                            while self.count < 8 {
                                let mut buf = std::mem::take(&mut self.bufs[self.count]);
                                match poll_read_once(source, &mut buf, cx) {
                                    Poll::Ready(Ok(0)) => {
                                        eof = true;
                                        self.bufs[self.count] = buf;
                                        break;
                                    }
                                    Poll::Ready(Ok(n)) => {
                                        self.lens[self.count] = n;
                                        self.bufs[self.count] = buf;
                                        self.count += 1;
                                    }
                                    Poll::Ready(Err(error)) => {
                                        self.bufs[self.count] = buf;
                                        return Poll::Ready(Err(error));
                                    }
                                    Poll::Pending => {
                                        self.bufs[self.count] = buf;
                                        break;
                                    }
                                }
                            }
                            if self.count == 0 {
                                if eof {
                                    self.phase = 3;
                                    continue;
                                }
                                return Poll::Pending;
                            }
                            self.index = 0;
                            self.offset = 0;
                            self.phase = 1;
                        }
                        1 => {
                            let slices: Vec<IoSlice<'_>> = (self.index..self.count)
                                .map(|i| {
                                    let start = if i == self.index { self.offset } else { 0 };
                                    IoSlice::new(&self.bufs[i][start..self.lens[i]])
                                })
                                .collect();
                            match Pin::new(&mut *sink).poll_write_vectored(cx, &slices) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(mut n)) => {
                                    self.copied += n as u64;
                                    while n > 0 && self.index < self.count {
                                        let left = self.lens[self.index] - self.offset;
                                        if n >= left {
                                            n -= left;
                                            self.index += 1;
                                            self.offset = 0;
                                        } else {
                                            self.offset += n;
                                            n = 0;
                                        }
                                    }
                                    if self.index == self.count {
                                        self.phase = 2;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Eight::new();
        let mut down = Eight::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v23(a: Stream, b: Stream) -> RelayFuture {
    // Копит в растущий BytesMut, пока источник не отдаст Pending; запись
    // одним куском без ожидания заполнения фиксированного буфера.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Growing {
            buf: BytesMut,
            written: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl Growing {
            fn new() -> Self {
                Self {
                    buf: BytesMut::with_capacity(CHUNK),
                    written: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            let mut eof = false;
                            loop {
                                self.buf.reserve(CHUNK);
                                let spare = self.buf.spare_capacity_mut();
                                let mut read_buf = ReadBuf::new(unsafe {
                                    std::slice::from_raw_parts_mut(
                                        spare.as_mut_ptr().cast::<u8>(),
                                        spare.len(),
                                    )
                                });
                                match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                    Poll::Ready(Ok(())) => {
                                        let n = read_buf.filled().len();
                                        if n == 0 {
                                            eof = true;
                                            break;
                                        }
                                        unsafe {
                                            self.buf.set_len(self.buf.len() + n);
                                        }
                                    }
                                    Poll::Ready(Err(error)) => {
                                        return Poll::Ready(Err(error));
                                    }
                                    Poll::Pending => break,
                                }
                            }
                            if self.buf.is_empty() {
                                if eof {
                                    self.phase = 2;
                                    continue;
                                }
                                return Poll::Pending;
                            }
                            self.written = 0;
                            self.phase = 1;
                        }
                        1 => match Pin::new(&mut *sink).poll_write(cx, &self.buf[self.written..]) {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                            }
                            Poll::Ready(Ok(n)) => {
                                self.written += n;
                                self.copied += n as u64;
                                if self.written == self.buf.len() {
                                    self.buf.clear();
                                    self.phase = 3;
                                }
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Growing::new();
        let mut down = Growing::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v24(a: Stream, b: Stream) -> RelayFuture {
    // Батч с таймером: после первого байта копим ещё 100 µs, затем пишем
    // всё накопленное. Ограничивает latency батча.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Timed {
            buf: Vec<u8>,
            filled: usize,
            written: usize,
            copied: u64,
            phase: u8,
            timer: Option<tokio::time::Instant>,
            done: bool,
        }
        impl Timed {
            fn new() -> Self {
                Self {
                    buf: vec![0; CHUNK],
                    filled: 0,
                    written: 0,
                    copied: 0,
                    phase: 0,
                    timer: None,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            let mut eof = false;
                            while self.filled < self.buf.len() {
                                let n = match poll_read_once(
                                    source,
                                    &mut self.buf[self.filled..],
                                    cx,
                                ) {
                                    Poll::Ready(Ok(n)) => n,
                                    Poll::Ready(Err(error)) => {
                                        return Poll::Ready(Err(error));
                                    }
                                    Poll::Pending => break,
                                };
                                if n == 0 {
                                    eof = true;
                                    break;
                                }
                                self.filled += n;
                                if self.timer.is_none() {
                                    self.timer = Some(
                                        tokio::time::Instant::now() + Duration::from_micros(100),
                                    );
                                }
                            }
                            if let Some(at) = self.timer {
                                if tokio::time::Instant::now() >= at
                                    || self.filled == self.buf.len()
                                {
                                    self.timer = None;
                                } else {
                                    let sleep = tokio::time::sleep_until(at);
                                    tokio::pin!(sleep);
                                    if sleep.poll(cx).is_ready() {
                                        self.timer = None;
                                    }
                                }
                            }
                            if self.filled == 0 {
                                if eof {
                                    self.phase = 2;
                                    continue;
                                }
                                return Poll::Pending;
                            }
                            self.written = 0;
                            self.phase = 1;
                        }
                        1 => {
                            match Pin::new(&mut *sink)
                                .poll_write(cx, &self.buf[self.written..self.filled])
                            {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(n)) => {
                                    self.written += n;
                                    self.copied += n as u64;
                                    if self.written == self.filled {
                                        self.filled = 0;
                                        self.phase = 3;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Timed::new();
        let mut down = Timed::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v25(a: Stream, b: Stream) -> RelayFuture {
    // BufWriter на sink: мелкие записи копятся внутри писателя, flush -
    // на EOF/заполнении буфера.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up = tokio::spawn(pump_bufwriter(b_read, a_write));
        let down = tokio::spawn(pump_bufwriter(a_read, b_write));
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

async fn pump_bufwriter(mut source: ReadHalf<Stream>, sink: WriteHalf<Stream>) -> io::Result<u64> {
    let mut sink = BufWriter::with_capacity(CHUNK, sink);
    let mut buf = vec![0; CHUNK];
    let mut total = 0;
    loop {
        let n = source.read(&mut buf).await?;
        if n == 0 {
            sink.flush().await?;
            sink.shutdown().await?;
            return Ok(total);
        }
        sink.write_all(&buf[..n]).await?;
        total += n as u64;
    }
}

fn v26(a: Stream, b: Stream) -> RelayFuture {
    // tokio::io::copy на каждое направление (8 КиБ внутренний буфер),
    // без явного flush: flush делает shutdown.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up = tokio::spawn(async move {
            let mut source = b_read;
            let mut sink = a_write;
            let total = tokio::io::copy(&mut source, &mut sink).await?;
            sink.shutdown().await?;
            Ok::<_, io::Error>(total)
        });
        let down = tokio::spawn(async move {
            let mut source = a_read;
            let mut sink = b_write;
            let total = tokio::io::copy(&mut source, &mut sink).await?;
            sink.shutdown().await?;
            Ok::<_, io::Error>(total)
        });
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

fn v27(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        let (up, down) = tokio::io::copy_bidirectional(&mut a, &mut b).await?;
        Ok((up, down))
    })
}

fn v28(a: Stream, b: Stream) -> RelayFuture {
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        let (up, down) =
            tokio::io::copy_bidirectional_with_sizes(&mut a, &mut b, CHUNK, CHUNK).await?;
        Ok((up, down))
    })
}

// ---------------------------------------------------------------------------
// Варианты 29-35: владение буфером и пулы
// ---------------------------------------------------------------------------

type LocalPool = Arc<Mutex<Vec<Vec<u8>>>>;

fn checkout(pool: &LocalPool) -> Vec<u8> {
    pool.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop()
        .unwrap_or_else(|| vec![0; CHUNK])
}

fn checkin(pool: &LocalPool, mut buffer: Vec<u8>) {
    buffer.fill(0);
    pool.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(buffer);
}

fn v29(a: Stream, b: Stream) -> RelayFuture {
    // Пул Vec<u8> на процесс: буферы возвращаются после соединения,
    // сам цикл - state machine на направление.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        let pool: LocalPool = Arc::new(Mutex::new(Vec::new()));
        struct Pooled {
            pool: LocalPool,
            buf: Vec<u8>,
            filled: usize,
            written: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl Pooled {
            fn new(pool: &LocalPool) -> Self {
                Self {
                    pool: Arc::clone(pool),
                    buf: checkout(pool),
                    filled: 0,
                    written: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            let mut read_buf = ReadBuf::new(&mut self.buf);
                            match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                Poll::Ready(Ok(())) => {
                                    self.filled = read_buf.filled().len();
                                    if self.filled == 0 {
                                        self.phase = 2;
                                    } else {
                                        self.written = 0;
                                        self.phase = 1;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        1 => {
                            match Pin::new(&mut *sink)
                                .poll_write(cx, &self.buf[self.written..self.filled])
                            {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(n)) => {
                                    self.written += n;
                                    self.copied += n as u64;
                                    if self.written == self.filled {
                                        self.phase = 3;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        impl Drop for Pooled {
            fn drop(&mut self) {
                let buffer = std::mem::take(&mut self.buf);
                if !buffer.is_empty() {
                    checkin(&self.pool, buffer);
                }
            }
        }
        let mut up = Pooled::new(&pool);
        let mut down = Pooled::new(&pool);
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v30(a: Stream, b: Stream) -> RelayFuture {
    // Boxed array на направление: фиксированный размер в куче, без Vec.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct Boxed {
            buf: Box<[u8; CHUNK]>,
            filled: usize,
            written: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl Boxed {
            fn new() -> Self {
                Self {
                    buf: Box::new([0; CHUNK]),
                    filled: 0,
                    written: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            let mut read_buf = ReadBuf::new(&mut self.buf[..]);
                            match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                Poll::Ready(Ok(())) => {
                                    self.filled = read_buf.filled().len();
                                    if self.filled == 0 {
                                        self.phase = 2;
                                    } else {
                                        self.written = 0;
                                        self.phase = 1;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        1 => {
                            match Pin::new(&mut *sink)
                                .poll_write(cx, &self.buf[self.written..self.filled])
                            {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(n)) => {
                                    self.written += n;
                                    self.copied += n as u64;
                                    if self.written == self.filled {
                                        self.phase = 3;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = Boxed::new();
        let mut down = Boxed::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v31(a: Stream, b: Stream) -> RelayFuture {
    // Стек: `[u8; 16K]` живёт в async-состоянии направления, без аллокации.
    Box::pin(async move {
        async fn pump_stack(
            mut source: ReadHalf<Stream>,
            mut sink: WriteHalf<Stream>,
        ) -> io::Result<u64> {
            let mut buf = [0u8; 16 * 1024];
            let mut total = 0;
            loop {
                let n = source.read(&mut buf).await?;
                if n == 0 {
                    sink.flush().await?;
                    sink.shutdown().await?;
                    return Ok(total);
                }
                sink.write_all(&buf[..n]).await?;
                sink.flush().await?;
                total += n as u64;
            }
        }
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up = tokio::spawn(pump_stack(b_read, a_write));
        let down = tokio::spawn(pump_stack(a_read, b_write));
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

fn v32(a: Stream, b: Stream) -> RelayFuture {
    // BytesMut + split_to/unsplit: блок уходит во writer как владение,
    // после записи его ёмкость возвращается в буфер без копирования.
    Box::pin(async move {
        async fn pump_unsplit(
            mut source: ReadHalf<Stream>,
            mut sink: WriteHalf<Stream>,
        ) -> io::Result<u64> {
            let mut buffer = BytesMut::with_capacity(CHUNK);
            let mut total = 0;
            loop {
                let n = source.read_buf(&mut buffer).await?;
                if n == 0 {
                    sink.flush().await?;
                    sink.shutdown().await?;
                    return Ok(total);
                }
                let mut chunk = buffer.split_to(n);
                sink.write_all(&chunk).await?;
                sink.flush().await?;
                total += n as u64;
                // Владелец байт - writer; в буфер возвращается только
                // пустая ёмкость, иначе следующий read допишет поверх старых.
                chunk.clear();
                buffer.unsplit(chunk);
            }
        }
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up = tokio::spawn(pump_unsplit(b_read, a_write));
        let down = tokio::spawn(pump_unsplit(a_read, b_write));
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

fn v33(a: Stream, b: Stream) -> RelayFuture {
    // Очередь Bytes-блоков в одном цикле: writer пишет цепочку через
    // write_all по очереди, без склейки и без канала.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct BytesQueue {
            queue: VecDeque<Bytes>,
            buffer: BytesMut,
            current: Option<Bytes>,
            offset: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl BytesQueue {
            fn new() -> Self {
                Self {
                    queue: VecDeque::new(),
                    buffer: BytesMut::with_capacity(CHUNK),
                    current: None,
                    offset: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            // Читаем один блок и кладём владение в очередь.
                            let mut eof = false;
                            self.buffer.reserve(CHUNK);
                            {
                                let spare = self.buffer.spare_capacity_mut();
                                let mut read_buf = ReadBuf::new(unsafe {
                                    std::slice::from_raw_parts_mut(
                                        spare.as_mut_ptr().cast::<u8>(),
                                        spare.len(),
                                    )
                                });
                                match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                    Poll::Ready(Ok(())) => {
                                        let n = read_buf.filled().len();
                                        if n == 0 {
                                            eof = true;
                                        } else {
                                            unsafe {
                                                self.buffer.set_len(self.buffer.len() + n);
                                            }
                                            self.queue.push_back(self.buffer.split().freeze());
                                        }
                                    }
                                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                    Poll::Pending => {}
                                }
                            }
                            if self.queue.is_empty() {
                                if eof {
                                    self.phase = 2;
                                    continue;
                                }
                                return Poll::Pending;
                            }
                            self.current = self.queue.pop_front();
                            self.offset = 0;
                            self.phase = 1;
                        }
                        1 => {
                            let Some(current) = &self.current else {
                                self.phase = 0;
                                continue;
                            };
                            match Pin::new(&mut *sink).poll_write(cx, &current[self.offset..]) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(n)) => {
                                    self.offset += n;
                                    self.copied += n as u64;
                                    if self.offset == current.len() {
                                        self.current = None;
                                        self.phase = 3;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = BytesQueue::new();
        let mut down = BytesQueue::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v34(a: Stream, b: Stream) -> RelayFuture {
    // Кольцо из Bytes-блоков с vectored-записью всей очереди за один poll.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        struct RingBytes {
            queue: VecDeque<Bytes>,
            buffer: BytesMut,
            index: usize,
            offset: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl RingBytes {
            fn new() -> Self {
                Self {
                    queue: VecDeque::new(),
                    buffer: BytesMut::with_capacity(CHUNK),
                    index: 0,
                    offset: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            self.queue.clear();
                            self.index = 0;
                            self.offset = 0;
                            let mut eof = false;
                            while self.queue.len() < 4 {
                                self.buffer.reserve(CHUNK);
                                let spare = self.buffer.spare_capacity_mut();
                                let mut read_buf = ReadBuf::new(unsafe {
                                    std::slice::from_raw_parts_mut(
                                        spare.as_mut_ptr().cast::<u8>(),
                                        spare.len(),
                                    )
                                });
                                match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                    Poll::Ready(Ok(())) => {
                                        let n = read_buf.filled().len();
                                        if n == 0 {
                                            eof = true;
                                            break;
                                        }
                                        unsafe {
                                            self.buffer.set_len(self.buffer.len() + n);
                                        }
                                        self.queue.push_back(self.buffer.split().freeze());
                                    }
                                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                    Poll::Pending => break,
                                }
                            }
                            if self.queue.is_empty() {
                                if eof {
                                    self.phase = 2;
                                    continue;
                                }
                                return Poll::Pending;
                            }
                            self.phase = 1;
                        }
                        1 => {
                            let slices: Vec<IoSlice<'_>> = self
                                .queue
                                .iter()
                                .enumerate()
                                .map(|(i, chunk)| {
                                    let start = if i == 0 { self.offset } else { 0 };
                                    IoSlice::new(&chunk[start..])
                                })
                                .collect();
                            match Pin::new(&mut *sink).poll_write_vectored(cx, &slices) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(mut n)) => {
                                    self.copied += n as u64;
                                    while n > 0 {
                                        let Some(front) = self.queue.front() else {
                                            break;
                                        };
                                        let left = front.len() - self.offset;
                                        if n >= left {
                                            n -= left;
                                            self.queue.pop_front();
                                            self.offset = 0;
                                        } else {
                                            self.offset += n;
                                            n = 0;
                                        }
                                    }
                                    if self.queue.is_empty() {
                                        self.phase = 3;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        let mut up = RingBytes::new();
        let mut down = RingBytes::new();
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

fn v35(a: Stream, b: Stream) -> RelayFuture {
    // Общий пул на оба направления: буферы выдаются по требованию,
    // конкуренция за пул через Mutex.
    Box::pin(async move {
        let mut a = a;
        let mut b = b;
        let pool: LocalPool = Arc::new(Mutex::new((0..4).map(|_| vec![0; CHUNK]).collect()));
        struct SharedPooled {
            pool: LocalPool,
            buf: Vec<u8>,
            filled: usize,
            written: usize,
            copied: u64,
            phase: u8,
            done: bool,
        }
        impl SharedPooled {
            fn new(pool: &LocalPool) -> Self {
                Self {
                    pool: Arc::clone(pool),
                    buf: checkout(pool),
                    filled: 0,
                    written: 0,
                    copied: 0,
                    phase: 0,
                    done: false,
                }
            }

            fn poll<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
                &mut self,
                cx: &mut Context<'_>,
                source: &mut R,
                sink: &mut W,
            ) -> Poll<io::Result<()>> {
                loop {
                    match self.phase {
                        0 => {
                            let mut read_buf = ReadBuf::new(&mut self.buf);
                            match Pin::new(&mut *source).poll_read(cx, &mut read_buf) {
                                Poll::Ready(Ok(())) => {
                                    self.filled = read_buf.filled().len();
                                    if self.filled == 0 {
                                        self.phase = 2;
                                    } else {
                                        self.written = 0;
                                        self.phase = 1;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        1 => {
                            match Pin::new(&mut *sink)
                                .poll_write(cx, &self.buf[self.written..self.filled])
                            {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                                }
                                Poll::Ready(Ok(n)) => {
                                    self.written += n;
                                    self.copied += n as u64;
                                    if self.written == self.filled {
                                        self.phase = 3;
                                    }
                                }
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        3 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 0,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        2 => match Pin::new(&mut *sink).poll_flush(cx) {
                            Poll::Ready(Ok(())) => self.phase = 4,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                        _ => match Pin::new(&mut *sink).poll_shutdown(cx) {
                            Poll::Ready(Ok(())) => {
                                self.done = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Pending => return Poll::Pending,
                        },
                    }
                }
            }
        }
        impl Drop for SharedPooled {
            fn drop(&mut self) {
                let buffer = std::mem::take(&mut self.buf);
                if !buffer.is_empty() {
                    checkin(&self.pool, buffer);
                }
            }
        }
        let mut up = SharedPooled::new(&pool);
        let mut down = SharedPooled::new(&pool);
        std::future::poll_fn(|cx| {
            let up_poll = up.poll(cx, &mut a, &mut b);
            let down_poll = down.poll(cx, &mut b, &mut a);
            if let Poll::Ready(Err(error)) = up_poll {
                return Poll::Ready(Err(error));
            }
            if let Poll::Ready(Err(error)) = down_poll {
                return Poll::Ready(Err(error));
            }
            if up.done && down.done {
                return Poll::Ready(Ok((up.copied, down.copied)));
            }
            Poll::Pending
        })
        .await
    })
}

// ---------------------------------------------------------------------------
// Варианты 36-40: полузакрытие, таймауты, управление задачами
// ---------------------------------------------------------------------------

fn v36(a: Stream, b: Stream) -> RelayFuture {
    // Полузакрытие без явного flush: shutdown сразу после EOF источника.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up = tokio::spawn(pump_no_flush(b_read, a_write));
        let down = tokio::spawn(pump_no_flush(a_read, b_write));
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

fn v37(a: Stream, b: Stream) -> RelayFuture {
    // Полузакрытие с flush перед shutdown и 1 с грейсом на drain второй
    // стороны: JoinSet и timeout после первой завершившейся задачи.
    Box::pin(async move {
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let mut tasks = JoinSet::new();
        tasks.spawn(pump_basic(b_read, a_write));
        tasks.spawn(pump_basic(a_read, b_write));
        let mut copied = [0u64; 2];
        let mut completed = 0usize;
        if let Some(result) = tasks.join_next().await {
            copied[completed] = result??;
            completed += 1;
        }
        let grace = timeout(HALF_CLOSE_GRACE, async {
            while let Some(result) = tasks.join_next().await {
                if let Ok(Ok(bytes)) = result {
                    copied[completed] = bytes;
                }
            }
        });
        let _ = grace.await;
        Ok((copied[0], copied[1]))
    })
}

fn v38(a: Stream, b: Stream) -> RelayFuture {
    // Перед shutdown направления ждём 1 мс: шанс, что встречные данные
    // уже в пути; цена - задержка FIN.
    Box::pin(async move {
        async fn pump_grace(
            mut source: ReadHalf<Stream>,
            mut sink: WriteHalf<Stream>,
        ) -> io::Result<u64> {
            let mut buf = vec![0; CHUNK];
            let mut total = 0;
            loop {
                let n = source.read(&mut buf).await?;
                if n == 0 {
                    sink.flush().await?;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    sink.shutdown().await?;
                    return Ok(total);
                }
                sink.write_all(&buf[..n]).await?;
                sink.flush().await?;
                total += n as u64;
            }
        }
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up = tokio::spawn(pump_grace(b_read, a_write));
        let down = tokio::spawn(pump_grace(a_read, b_write));
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

fn v39(a: Stream, b: Stream) -> RelayFuture {
    // Слот соединения освобождается на первом полузакрытии: общий AtomicBool
    // взводит первая завершившаяся половина.
    Box::pin(async move {
        let released = Arc::new(AtomicBool::new(false));
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up_flag = Arc::clone(&released);
        let down_flag = Arc::clone(&released);
        let up = tokio::spawn(async move {
            let result = pump_basic(b_read, a_write).await;
            up_flag.store(true, Ordering::Release);
            result
        });
        let down = tokio::spawn(async move {
            let result = pump_basic(a_read, b_write).await;
            down_flag.store(true, Ordering::Release);
            result
        });
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

fn v40(a: Stream, b: Stream) -> RelayFuture {
    // Один общий watch-дедлайн: любая активность продлевает connIdle,
    // полузакрытие переключает на downlinkOnly/uplinkOnly (упрощённая
    // модель policy без отдельного таймера на направление).
    Box::pin(async move {
        let (activity_tx, activity_rx) = watch::channel(0u64);
        let shared = watch::Receiver::clone(&activity_rx);
        let (a_read, a_write) = split(a);
        let (b_read, b_write) = split(b);
        let up = tokio::spawn(pump_activity(b_read, a_write, activity_tx.clone(), shared));
        let down = tokio::spawn(pump_activity(a_read, b_write, activity_tx, activity_rx));
        let (up, down) = tokio::join!(up, down);
        Ok((up??, down??))
    })
}

async fn pump_activity(
    mut source: ReadHalf<Stream>,
    mut sink: WriteHalf<Stream>,
    activity: watch::Sender<u64>,
    mut peer: watch::Receiver<u64>,
) -> io::Result<u64> {
    let mut buf = vec![0; CHUNK];
    let mut total = 0;
    loop {
        let read = source.read(&mut buf);
        tokio::pin!(read);
        let n = tokio::select! {
            biased;
            result = &mut read => result?,
            changed = peer.changed() => {
                if changed.is_err() {
                    return Ok(total);
                }
                continue;
            }
        };
        if n == 0 {
            sink.flush().await?;
            sink.shutdown().await?;
            return Ok(total);
        }
        sink.write_all(&buf[..n]).await?;
        sink.flush().await?;
        total += n as u64;
        let _ = activity.send(total);
    }
}

// ---------------------------------------------------------------------------
// Таблица вариантов
// ---------------------------------------------------------------------------

fn variants() -> Vec<Variant> {
    vec![
        Variant {
            id: "v01",
            family: "sm",
            note: "state machine: read/write/flush, pool Vec",
            run: v01,
        },
        Variant {
            id: "v02",
            family: "sm",
            note: "без Flushing: flush только перед shutdown",
            run: v02,
        },
        Variant {
            id: "v03",
            family: "sm",
            note: "ленивый flush на Pending источника",
            run: v03,
        },
        Variant {
            id: "v04",
            family: "sm",
            note: "batch: читать до Pending/полного буфера, одна запись",
            run: v04,
        },
        Variant {
            id: "v05",
            family: "sm",
            note: "цепочка до 4 блоков + write_vectored",
            run: v05,
        },
        Variant {
            id: "v06",
            family: "sm",
            note: "кольцевой буфер, запись из головы",
            run: v06,
        },
        Variant {
            id: "v07",
            family: "sm",
            note: "один общий буфер на оба направления",
            run: v07,
        },
        Variant {
            id: "v08",
            family: "sm",
            note: "double-buffer, чередование буферов",
            run: v08,
        },
        Variant {
            id: "v09",
            family: "sm",
            note: "pipeline: read-ahead в свободный буфер",
            run: v09,
        },
        Variant {
            id: "v10",
            family: "sm",
            note: "flush раз в 4 блока",
            run: v10,
        },
        Variant {
            id: "v11",
            family: "join",
            note: "split + join, pump на направление",
            run: v11,
        },
        Variant {
            id: "v12",
            family: "join",
            note: "split + join, чтение до полного буфера",
            run: v12,
        },
        Variant {
            id: "v13",
            family: "join",
            note: "split + join, Vec на каждый блок",
            run: v13,
        },
        Variant {
            id: "v14",
            family: "join",
            note: "split + join, BytesMut read_buf",
            run: v14,
        },
        Variant {
            id: "v15",
            family: "join",
            note: "split + join, без flush до shutdown",
            run: v15,
        },
        Variant {
            id: "v16",
            family: "tasks",
            note: "2 задачи на split-половинах",
            run: v16,
        },
        Variant {
            id: "v17",
            family: "tasks",
            note: "4 задачи, bounded mpsc<Vec>, backpressure",
            run: v17,
        },
        Variant {
            id: "v18",
            family: "tasks",
            note: "4 задачи, bounded mpsc<Bytes>, передача владения",
            run: v18,
        },
        Variant {
            id: "v19",
            family: "tasks",
            note: "4 задачи, unbounded mpsc (антипример)",
            run: v19,
        },
        Variant {
            id: "v20",
            family: "tasks",
            note: "watch полузакрытия + grace",
            run: v20,
        },
        Variant {
            id: "v21",
            family: "vectored",
            note: "два чтения + одна writev",
            run: v21,
        },
        Variant {
            id: "v22",
            family: "vectored",
            note: "до 8 чтений + одна writev",
            run: v22,
        },
        Variant {
            id: "v23",
            family: "batch",
            note: "растущий BytesMut до Pending",
            run: v23,
        },
        Variant {
            id: "v24",
            family: "batch",
            note: "батч с таймером 100 µs",
            run: v24,
        },
        Variant {
            id: "v25",
            family: "batch",
            note: "BufWriter на sink",
            run: v25,
        },
        Variant {
            id: "v26",
            family: "tokio",
            note: "tokio::io::copy на направление",
            run: v26,
        },
        Variant {
            id: "v27",
            family: "tokio",
            note: "copy_bidirectional (baseline T303)",
            run: v27,
        },
        Variant {
            id: "v28",
            family: "tokio",
            note: "copy_bidirectional_with_sizes 64K",
            run: v28,
        },
        Variant {
            id: "v29",
            family: "buffer",
            note: "пул Vec на процесс",
            run: v29,
        },
        Variant {
            id: "v30",
            family: "buffer",
            note: "Box<[u8; 64K]> на направление",
            run: v30,
        },
        Variant {
            id: "v31",
            family: "buffer",
            note: "стековый [u8; 16K] в async-состоянии",
            run: v31,
        },
        Variant {
            id: "v32",
            family: "buffer",
            note: "BytesMut split_to/unsplit",
            run: v32,
        },
        Variant {
            id: "v33",
            family: "buffer",
            note: "очередь Bytes в одном цикле",
            run: v33,
        },
        Variant {
            id: "v34",
            family: "buffer",
            note: "кольцо Bytes + writev",
            run: v34,
        },
        Variant {
            id: "v35",
            family: "buffer",
            note: "общий пул на оба направления",
            run: v35,
        },
        Variant {
            id: "v36",
            family: "halfclose",
            note: "shutdown без явного flush",
            run: v36,
        },
        Variant {
            id: "v37",
            family: "halfclose",
            note: "flush+shutdown, JoinSet, grace 1 с",
            run: v37,
        },
        Variant {
            id: "v38",
            family: "halfclose",
            note: "пауза 1 мс перед shutdown",
            run: v38,
        },
        Variant {
            id: "v39",
            family: "halfclose",
            note: "слот освобождается на первом FIN",
            run: v39,
        },
        Variant {
            id: "v40",
            family: "halfclose",
            note: "общий watch-дедлайн активности",
            run: v40,
        },
    ]
}

// ---------------------------------------------------------------------------
// Стенд
// ---------------------------------------------------------------------------

async fn echo(mut stream: DuplexStream) -> io::Result<()> {
    let mut buf = vec![0; CHUNK];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            stream.shutdown().await?;
            return Ok(());
        }
        stream.write_all(&buf[..n]).await?;
        stream.flush().await?;
    }
}

async fn client(mut stream: DuplexStream, payload: Arc<Vec<u8>>) -> io::Result<()> {
    stream.write_all(&payload).await?;
    stream.shutdown().await?;
    let mut got = vec![0; payload.len()];
    stream.read_exact(&mut got).await?;
    if got != *payload {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "payload mismatch",
        ));
    }
    let mut extra = [0u8; 1];
    let n = stream.read(&mut extra).await?;
    if n != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "extra bytes"));
    }
    Ok(())
}

async fn server_close(mut stream: DuplexStream, payload: Arc<Vec<u8>>) -> io::Result<()> {
    stream.write_all(&payload).await?;
    stream.shutdown().await?;
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await?;
    if !got.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected uplink",
        ));
    }
    Ok(())
}

fn cpu_ns() -> Option<u64> {
    let schedstat = std::fs::read_to_string("/proc/self/schedstat").ok()?;
    schedstat.split_whitespace().next()?.parse().ok()
}

fn rss_kib(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with(field))
                .and_then(|line| line.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

async fn roundtrip(
    variant: &Variant,
    payload: &[u8],
    counters: &[Arc<Counters>; 2],
    reverse: bool,
) -> io::Result<Duration> {
    let (client_side, relay_a) = duplex(DUPLEX_CAP);
    let (relay_b, peer_side) = duplex(DUPLEX_CAP);
    let a = Counted::new(relay_a, Arc::clone(&counters[0]));
    let b = Counted::new(relay_b, Arc::clone(&counters[1]));
    let data = Arc::new(payload.to_vec());
    let (peer, client_task) = if reverse {
        let peer = tokio::spawn(server_close(peer_side, Arc::clone(&data)));
        let client_task = tokio::spawn(async move {
            let mut stream = client_side;
            let mut got = vec![0; data.len()];
            stream.read_exact(&mut got).await?;
            if got != *data {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "payload mismatch",
                ));
            }
            let mut extra = [0u8; 1];
            if stream.read(&mut extra).await? != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "extra bytes"));
            }
            Ok::<_, io::Error>(())
        });
        (peer, client_task)
    } else {
        let peer = tokio::spawn(echo(peer_side));
        let client_task = tokio::spawn(client(client_side, Arc::clone(&data)));
        (peer, client_task)
    };

    let started = Instant::now();
    let relay_result = timeout(ROUND_TIMEOUT, (variant.run)(a, b)).await;
    let elapsed = started.elapsed();
    match relay_result {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            peer.abort();
            client_task.abort();
            return Err(error);
        }
        Err(_) => {
            peer.abort();
            client_task.abort();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "relay timeout"));
        }
    }
    match timeout(ROUND_TIMEOUT, peer).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => return Err(error),
        Ok(Err(error)) => return Err(io::Error::other(error)),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "peer timeout")),
    }
    match timeout(ROUND_TIMEOUT, client_task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => return Err(error),
        Ok(Err(error)) => return Err(io::Error::other(error)),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "client timeout")),
    }
    Ok(elapsed)
}

fn verify(variant: &Variant, runtime: &tokio::runtime::Runtime) -> io::Result<()> {
    let counters = [Counters::new(), Counters::new()];
    let mut payload = vec![0u8; 256 * 1024 + 37];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    runtime.block_on(roundtrip(variant, &payload, &counters, false))?;
    let counters = [Counters::new(), Counters::new()];
    runtime.block_on(roundtrip(variant, &payload, &counters, true))?;
    Ok(())
}

struct Measurement {
    polls: [u64; 8],
    mib_s: f64,
    us_per_mib: f64,
    rss_peak_kib: u64,
}

fn measure(
    variant: &Variant,
    runtime: &tokio::runtime::Runtime,
    payload: &[u8],
    iterations: usize,
) -> io::Result<Measurement> {
    let counters = [Counters::new(), Counters::new()];
    // Один разогрев.
    runtime.block_on(roundtrip(variant, payload, &counters, false))?;
    counters[0].reset();
    counters[1].reset();

    let cpu_start = cpu_ns();
    let started = Instant::now();
    for _ in 0..iterations {
        runtime.block_on(roundtrip(variant, payload, &counters, false))?;
    }
    let elapsed = started.elapsed();
    let cpu = cpu_ns().zip(cpu_start).map(|(end, start)| end - start);

    let polls = {
        let a = counters[0].snapshot();
        let b = counters[1].snapshot();
        let mut total = [0u64; 8];
        for index in 0..8 {
            total[index] = a[index] + b[index];
        }
        total
    };
    let bytes = (payload.len() * iterations * 2) as f64 / (1024.0 * 1024.0);
    let seconds = elapsed.as_secs_f64();
    let cpu_mib = cpu.map(|ns| ns as f64 / 1e6).unwrap_or(0.0) / bytes;
    Ok(Measurement {
        polls,
        mib_s: bytes / seconds,
        us_per_mib: cpu_mib,
        rss_peak_kib: rss_kib("VmHWM"),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let iterations = args
        .iter()
        .position(|arg| arg == "--iters")
        .and_then(|index| args.get(index + 1))
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1000);
    let only = args
        .iter()
        .position(|arg| arg == "--only")
        .and_then(|index| args.get(index + 1))
        .cloned();
    let verify_only = args.iter().any(|arg| arg == "--verify");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");
    let payload = vec![0x3Cu8; 64 * 1024];
    let variants = variants();

    if verify_only {
        let mut failed = 0;
        for variant in &variants {
            match verify(variant, &runtime) {
                Ok(()) => println!("verify[{}]: ok", variant.id),
                Err(error) => {
                    failed += 1;
                    println!("verify[{}]: FAIL {error}", variant.id);
                }
            }
        }
        if failed > 0 {
            std::process::exit(1);
        }
        return;
    }

    println!(
        "variant,family,note,iterations,mib_s,us_per_mib,read_polls,read_ready,read_bytes,write_polls,write_ready,write_bytes,flush_polls,shutdown_polls,rss_peak_kib"
    );
    for variant in &variants {
        if let Some(only) = &only
            && variant.id != only
        {
            continue;
        }
        if let Err(error) = verify(variant, &runtime) {
            println!("{}: verify FAIL: {error}", variant.id);
            continue;
        }
        match measure(variant, &runtime, &payload, iterations) {
            Ok(measurement) => {
                println!(
                    "{},{},{},{},{:.1},{:.1},{},{},{},{},{},{},{},{},{}",
                    variant.id,
                    variant.family,
                    variant.note,
                    iterations,
                    measurement.mib_s,
                    measurement.us_per_mib,
                    measurement.polls[0],
                    measurement.polls[1],
                    measurement.polls[2],
                    measurement.polls[3],
                    measurement.polls[4],
                    measurement.polls[5],
                    measurement.polls[6],
                    measurement.polls[7],
                    measurement.rss_peak_kib
                );
            }
            Err(error) => println!("{}: measure FAIL: {error}", variant.id),
        }
    }
}
