//! Fair per-session scheduling for the mux writer (DRR).
//!
//! The FIFO writer ([`super::writer::ShardedWriter`]) serializes frames in
//! submission order: a bulk session that queues a 32 KiB write delays every
//! interactive frame behind it on the same shard. That is head-of-line
//! blocking between sessions, and it is structural, not a tuning problem:
//! an input-queued switch with FIFO output loses a large part of its
//! throughput to HOL (Karol et al. 1987), while fair queueing disciplines
//! (WFQ, Demers et al. 1989; DRR, Shreedhar & Varghese 1996) isolate flows.
//!
//! This module adds a deficit-round-robin scheduler between the sessions of
//! one mux connection:
//!
//! - every session owns a FIFO queue; frames of one session never reorder;
//! - a session may send up to one byte quantum ([`QUANTUM_BYTES`]) per round,
//!   so a session of 8 KiB frames and one of 64 B frames get the same bytes,
//!   not the same frames;
//! - frames that are not payload (`New`, `End`, `KeepAlive`) are served from
//!   a priority lane, at most [`SERVICE_BURST`] per data round, so a control
//!   frame never waits behind a bulk backlog but data still makes progress;
//! - the command channel is bounded and the scheduler stops admitting jobs
//!   above [`QUEUE_LIMIT_BYTES`], so queued payload stays bounded and the
//!   producers wait (the same backpressure the FIFO writer has).
//!
//! Selection: [`MuxScheduler::Priority`] is the default, [`MuxScheduler::Drr`]
//! is the same writer without the urgency groups and [`MuxScheduler::Fifo`]
//! keeps the old writer as an explicit fallback (`SVWIN_MUX_SCHEDULER`). A
//! value that is not a known flag keeps the default.
//!
//! [`MuxScheduler::Priority`] keeps the same writer and queues but adds a
//! static RFC 9218-style classification on top: a frame's urgency group is a
//! pure function of the frame itself - small payloads are latency-sensitive,
//! large ones are bulk, control frames ride the service lane - never of a
//! clock or of per-client history. The data lane is split into three urgency
//! groups served in a bounded outer round ([`GROUP_BURST`]) so interactive
//! traffic goes first while bulk keeps a guaranteed share. See
//! [`Drr::next_data_priority`].

use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasherDefault;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use bytes::BytesMut;
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::sync::{mpsc, oneshot};

use super::FastHasher;
use super::writer::{MuxWriter, OPTION_DATA, OutFrame, ShardedWriter, encode_out_frame};
use crate::outbound::BoxedStream;

/// Byte quantum of one session per DRR round when the scheduler is fixed:
/// one `STREAM_CHUNK`.
pub const QUANTUM_BYTES: usize = 8 * 1024;

/// Target bytes in one DRR round: with an adaptive quantum the round stays
/// this size whatever the number of active sessions, so the worst-case wait
/// of a session (`round / rate`) does not grow with the flow count.
const ROUND_BYTES: usize = 64 * 1024;

/// Lower bound of the adaptive quantum: below it the per-frame bookkeeping
/// dominates the payload served.
const MIN_QUANTUM: usize = 1024;

/// Upper bound of the adaptive quantum (the fixed default).
const MAX_QUANTUM: usize = QUANTUM_BYTES;

/// Service (non-payload) frames served between two data rounds.
const SERVICE_BURST: usize = 8;

/// Frames encoded into one physical write.
const BATCH_FRAMES: usize = 64;

/// Bytes encoded into one physical write.
const BATCH_BYTES: usize = 64 * 1024;

/// Commands queued for the scheduler. Together with
/// [`QUEUE_LIMIT_BYTES`] this bounds queued payload.
const COMMAND_QUEUE: usize = 64;

/// Queued frame bytes the scheduler admits before it stops draining the
/// command channel and lets producers wait. One job may overshoot it once
/// (progress guarantee for an oversize write).
const QUEUE_LIMIT_BYTES: usize = 2 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Priority classification (RFC 9218 semantics over the DRR above)
// ---------------------------------------------------------------------------

/// Urgency groups, highest first: urgency 0-1, 2-5 and 6-7.
const GROUPS: usize = 3;

/// Byte budget of one group visit per outer round. The high group is served
/// first every round; the lower groups keep a guaranteed share, so a
/// continuous interactive backlog cannot starve bulk: with 64+16+8 KiB the
/// bulk group still gets 1/11 of the wire when every group is backlogged.
const GROUP_BURST: [usize; GROUPS] = [64 * 1024, 16 * 1024, 8 * 1024];

/// Payload at or below which a data frame is latency-sensitive (group 0).
const SMALL_FRAME: usize = 2 * 1024;

/// Payload at or above which a data frame is bulk (group 2).
const LARGE_FRAME: usize = 4 * 1024;

/// Which writer a mux connection uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MuxScheduler {
    /// Submission-order FIFO writer, kept as the explicit legacy mode.
    Fifo,
    /// Deficit round robin between sessions.
    Drr,
    /// DRR plus RFC 9218-style urgency classes: interactive sessions are
    /// served first, bulk keeps a guaranteed share. The default: the tail of
    /// interactive writes drops from ~8.5 ms (FIFO) and ~4.2 ms (DRR) to
    /// ~2.2 ms under a saturated bulk backlog, while bulk throughput is
    /// unchanged (`docs/bench/1.5-mux-priority.md`).
    #[default]
    Priority,
}

impl MuxScheduler {
    /// Environment variable that selects the writer in production.
    pub const ENV: &'static str = "SVWIN_MUX_SCHEDULER";

    /// Parses a flag value; `fifo`/`drr`/`priority` (with aliases) select a
    /// writer, anything else keeps the default.
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "fifo" => Self::Fifo,
            "drr" | "fair" => Self::Drr,
            "priority" | "prio" | "9218" => Self::Priority,
            _ => Self::default(),
        }
    }

    /// The configured scheduler: `SVWIN_MUX_SCHEDULER=fifo` restores the
    /// legacy writer, `=drr` the plain fair one, `=priority` (or unset) the
    /// default hierarchical one.
    pub fn from_env() -> Self {
        std::env::var(Self::ENV).map_or(Self::default(), |value| Self::parse(&value))
    }
}

/// The writer a [`super::Shared`] owns: the FIFO fallback or the DRR one.
pub(crate) enum SelectedWriter {
    Fifo(ShardedWriter),
    Fair(FairWriter),
}

impl SelectedWriter {
    /// Starts the writer for `scheduler` on `half`.
    pub(crate) fn spawn(
        half: WriteHalf<BoxedStream>,
        scheduler: MuxScheduler,
        quantum: Option<usize>,
    ) -> Self {
        match scheduler {
            MuxScheduler::Fifo => Self::Fifo(ShardedWriter::spawn(half)),
            MuxScheduler::Drr => Self::Fair(FairWriter::spawn(half, quantum)),
            MuxScheduler::Priority => Self::Fair(FairWriter::spawn_priority(half, quantum)),
        }
    }
}

impl MuxWriter for SelectedWriter {
    async fn write(&self, frames: &[OutFrame]) -> io::Result<()> {
        match self {
            Self::Fifo(writer) => writer.write(frames).await,
            Self::Fair(writer) => writer.write(frames).await,
        }
    }

    async fn flush(&self) -> io::Result<()> {
        match self {
            Self::Fifo(writer) => writer.flush().await,
            Self::Fair(writer) => writer.flush().await,
        }
    }

    async fn close(&self) {
        match self {
            Self::Fifo(writer) => writer.close().await,
            Self::Fair(writer) => writer.close().await,
        }
    }
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "mux writer closed")
}

fn clone_error(err: &io::Error) -> io::Error {
    io::Error::new(err.kind(), err.to_string())
}

// ---------------------------------------------------------------------------
// Commands and completions
// ---------------------------------------------------------------------------

enum Cmd {
    /// One frame: the common submission (a stream's control frame or one
    /// datagram) stays allocation-free instead of becoming a one-element
    /// `Vec`.
    Frame(OutFrame, oneshot::Sender<io::Result<()>>),
    /// Frames of one session (the caller splits mixed batches) and the
    /// completion of the call.
    Job {
        frames: Vec<OutFrame>,
        done: oneshot::Sender<io::Result<()>>,
    },
    /// Resolves after every frame queued before it is written.
    Flush(oneshot::Sender<io::Result<()>>),
    /// Fails queued frames, shuts the write half down.
    Close(oneshot::Sender<()>),
}

/// Shared completion of one flush: one marker per non-empty session queue,
/// the flush resolves when every marker has been passed. Several flush calls
/// admitted in one writer turn share one marker set - the last barrier
/// implies every earlier one, so coalescing them keeps the contract and
/// makes a burst of flushes cost one marker per session instead of one per
/// flush.
struct FlushDone {
    remaining: AtomicUsize,
    done: StdMutex<Vec<oneshot::Sender<io::Result<()>>>>,
}

impl FlushDone {
    fn new(remaining: usize, done: Vec<oneshot::Sender<io::Result<()>>>) -> Self {
        Self {
            remaining: AtomicUsize::new(remaining),
            done: StdMutex::new(done),
        }
    }

    /// One marker passed; `true` when it was the last one and the flush is
    /// ready to resolve (after the current batch is on the wire).
    fn pass(&self) -> bool {
        let remaining = self
            .remaining
            .fetch_sub(1, Ordering::AcqRel)
            .saturating_sub(1);
        remaining == 0
    }

    fn finish(&self) {
        for done in self
            .done
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            let _ = done.send(Ok(()));
        }
    }

    fn fail(&self) {
        for done in self
            .done
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            let _ = done.send(Err(closed_error()));
        }
    }
}

/// One entry of a session queue.
enum Slot {
    Frame {
        frame: OutFrame,
        /// Set on the last frame of one submission.
        done: Option<oneshot::Sender<io::Result<()>>>,
    },
    /// Flush barrier marker; not a frame, not written.
    Flush(Arc<FlushDone>),
}

/// What [`Drr::pop_head`] found at the front of one session queue.
enum Popped {
    Frame {
        frame: OutFrame,
        done: Option<oneshot::Sender<io::Result<()>>>,
        empty: bool,
        service_head: bool,
    },
    Marker(Arc<FlushDone>),
    Empty,
}

// ---------------------------------------------------------------------------
// The scheduling discipline
// ---------------------------------------------------------------------------

struct Flow {
    queue: VecDeque<Slot>,
    /// Byte credit of the current DRR round; negative after one overshoot.
    deficit: i64,
}

impl Flow {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            deficit: 0,
        }
    }
}

/// Urgency group of one outbound frame, 0 highest.
///
/// RFC 9218 lets the application declare urgency, but mux carries no such
/// metadata, so the class comes from what the frame itself shows - its
/// payload size - and nothing else. No clock, no rate window, no per-client
/// history: the same frame is always scheduled the same way, which keeps the
/// hot path branch-cheap and the behaviour reproducible.
fn group_of(frame: &OutFrame) -> usize {
    if frame.option & OPTION_DATA == 0 {
        // Control frames ride the service lane; their group only matters
        // when a marker and a frame share a queue.
        return 1;
    }
    let payload = frame.payload.len();
    if payload <= SMALL_FRAME {
        0
    } else if payload >= LARGE_FRAME {
        2
    } else {
        1
    }
}

/// Outer round of the priority scheduler: a DRR over the urgency groups.
#[derive(Default)]
struct PriorityState {
    /// Sessions with a data head, per group.
    lanes: [VecDeque<u16>; GROUPS],
    /// Group of the visit in progress, if any.
    visiting: Option<usize>,
    /// Bytes served in the visit in progress.
    visit_bytes: usize,
    /// Inner quantum fixed at the start of the visit: recomputing it per pop
    /// from the shrinking lane would hand bigger quanta to the sessions served
    /// late in a visit and bias the round (measured: Jain 0.9956 instead of 1
    /// at 64 equal sessions).
    visit_quantum: i64,
    /// Groups already served in the current outer round (bitmask).
    visited: u8,
}

/// One frame selected for the next batch.
struct Selected {
    frame: OutFrame,
    done: Option<oneshot::Sender<io::Result<()>>>,
}

/// Deficit round robin over session queues with a bounded service lane.
pub(crate) struct Drr {
    /// Session queues keyed by session id. The key is a small integer and the
    /// map is touched several times per frame, so the reader's fast u16
    /// hasher is used instead of SipHash.
    flows: HashMap<u16, Flow, BuildHasherDefault<FastHasher>>,
    /// Sessions whose queue head is a non-payload frame.
    service: VecDeque<u16>,
    /// Sessions whose queue head is a payload frame (or a flush marker).
    data: VecDeque<u16>,
    /// Session of the data visit in progress, if any.
    current: Option<u16>,
    /// Service frames left before the next data visit.
    service_credit: usize,
    /// Flush completions whose last marker was passed; resolved after the
    /// batch that passed it is written.
    ready_flushes: Vec<Arc<FlushDone>>,
    /// Fixed quantum (`Some`) or the adaptive round (`None`).
    fixed_quantum: Option<i64>,
    queued_frames: usize,
    queued_bytes: usize,
    /// Priority-mode state; `None` is plain DRR.
    priority: Option<PriorityState>,
}

impl Drr {
    fn new(quantum: Option<usize>) -> Self {
        Self {
            flows: HashMap::default(),
            service: VecDeque::new(),
            data: VecDeque::new(),
            current: None,
            service_credit: SERVICE_BURST,
            ready_flushes: Vec::new(),
            fixed_quantum: quantum.map(|quantum| quantum.max(1) as i64),
            queued_frames: 0,
            queued_bytes: 0,
            priority: None,
        }
    }

    /// Same writer with the RFC 9218 priority classes enabled.
    fn new_priority(quantum: Option<usize>) -> Self {
        let mut drr = Self::new(quantum);
        drr.priority = Some(PriorityState::default());
        drr
    }

    /// Quantum of the next visit: fixed when configured, otherwise the round
    /// budget split over the active sessions (clamped to the region where
    /// bookkeeping stays below the payload).
    fn quantum(&self) -> i64 {
        if let Some(quantum) = self.fixed_quantum {
            return quantum;
        }
        let active = self.flows.len().max(1) as i64;
        ((ROUND_BYTES as i64) / active).clamp(MIN_QUANTUM as i64, MAX_QUANTUM as i64)
    }

    fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Enqueues one frame; `done` resolves when it is written.
    fn push_frame(&mut self, frame: OutFrame, done: oneshot::Sender<io::Result<()>>) {
        self.push_slot(
            frame.session,
            Slot::Frame {
                frame,
                done: Some(done),
            },
        );
    }

    /// Enqueues one submission; `done` is attached to its last frame.
    fn push_job(&mut self, frames: Vec<OutFrame>, done: oneshot::Sender<io::Result<()>>) {
        let last = frames.len().saturating_sub(1);
        let mut done = Some(done);
        for (index, frame) in frames.into_iter().enumerate() {
            let completion = if index == last { done.take() } else { None };
            self.push_slot(
                frame.session,
                Slot::Frame {
                    frame,
                    done: completion,
                },
            );
        }
    }

    /// Adds a flush marker behind the frames already queued in every
    /// non-empty session; empty sessions have nothing to wait for.
    ///
    /// Coalesced: every caller waits for the last barrier, which implies all
    /// the earlier ones (their frames are a subset), so one marker set
    /// serves a whole burst of flushes.
    fn push_flush_many(&mut self, dones: Vec<oneshot::Sender<io::Result<()>>>) {
        if dones.is_empty() {
            return;
        }
        let targets: Vec<u16> = self.flows.keys().copied().collect();
        if targets.is_empty() {
            for done in dones {
                let _ = done.send(Ok(()));
            }
            return;
        }
        let shared = Arc::new(FlushDone::new(targets.len(), dones));
        for session in targets {
            self.push_slot(session, Slot::Flush(Arc::clone(&shared)));
        }
    }

    fn push_slot(&mut self, session: u16, slot: Slot) {
        let was_empty = {
            let flow = self.flows.entry(session).or_insert_with(Flow::new);
            let was_empty = flow.queue.is_empty();
            if let Slot::Frame { frame, .. } = &slot {
                self.queued_frames += 1;
                self.queued_bytes += frame.wire_len();
            }
            flow.queue.push_back(slot);
            was_empty
        };
        if was_empty {
            self.enqueue_lane(session);
        }
    }

    /// Puts a non-empty session into the lane its head belongs to.
    fn enqueue_lane(&mut self, session: u16) {
        let Some(flow) = self.flows.get(&session) else {
            return;
        };
        let head = flow.queue.front();
        let service =
            matches!(head, Some(Slot::Frame { frame, .. }) if frame.option & OPTION_DATA == 0);
        if service {
            self.service.push_back(session);
            return;
        }
        // Markers do not need a priority lane: they are served by the normal
        // (middle) group so a flush is never held behind a bulk visit twice.
        let group = match head {
            Some(Slot::Frame { frame, .. }) => group_of(frame),
            _ => 1,
        };
        if let Some(priority) = &mut self.priority {
            priority.lanes[group].push_back(session);
        } else {
            self.data.push_back(session);
        }
    }

    /// Pops the head slot of `session`, updating flow and scheduler counters.
    /// `charge` subtracts the frame from the DRR deficit (data visits).
    fn pop_head(&mut self, session: u16, charge: bool) -> Popped {
        let Some(flow) = self.flows.get_mut(&session) else {
            return Popped::Empty;
        };
        match flow.queue.pop_front() {
            Some(Slot::Frame { frame, done }) => {
                let wire = frame.wire_len();
                self.queued_frames -= 1;
                self.queued_bytes -= wire;
                if charge {
                    flow.deficit -= wire as i64;
                }
                let empty = flow.queue.is_empty();
                let service_head = matches!(
                    flow.queue.front(),
                    Some(Slot::Frame { frame, .. }) if frame.option & OPTION_DATA == 0
                );
                Popped::Frame {
                    frame,
                    done,
                    empty,
                    service_head,
                }
            }
            Some(Slot::Flush(marker)) => Popped::Marker(marker),
            None => Popped::Empty,
        }
    }

    fn finish_flow(&mut self, session: u16, empty: bool, service_head: bool) {
        if empty {
            self.flows.remove(&session);
        } else if service_head {
            // A control frame at the head gets the priority lane even when
            // the data visit that revealed it still had deficit left.
            if let Some(flow) = self.flows.get_mut(&session) {
                flow.deficit = 0;
            }
            self.service.push_back(session);
        } else {
            let group = self
                .flows
                .get(&session)
                .and_then(|flow| flow.queue.front())
                .map_or(1, |slot| match slot {
                    Slot::Frame { frame, .. } => group_of(frame),
                    Slot::Flush(_) => 1,
                });
            if let Some(priority) = &mut self.priority {
                priority.lanes[group].push_back(session);
            } else {
                self.data.push_back(session);
            }
        }
    }

    /// Passes a marker; the flush resolves after the current batch.
    fn pass_marker(&mut self, marker: Arc<FlushDone>) {
        if marker.pass() {
            self.ready_flushes.push(marker);
        }
    }

    /// Flush completions to resolve once the batch in progress is written.
    fn take_ready_flushes(&mut self) -> Vec<Arc<FlushDone>> {
        std::mem::take(&mut self.ready_flushes)
    }

    fn next_service(&mut self) -> Option<Selected> {
        loop {
            let session = self.service.pop_front()?;
            match self.pop_head(session, false) {
                Popped::Frame {
                    frame, done, empty, ..
                } => {
                    if !empty {
                        self.enqueue_lane(session);
                    } else {
                        self.flows.remove(&session);
                    }
                    return Some(Selected { frame, done });
                }
                Popped::Marker(marker) => self.pass_marker(marker),
                Popped::Empty => {}
            }
        }
    }

    fn next_data(&mut self) -> Option<Selected> {
        if self.priority.is_some() {
            self.next_data_priority()
        } else {
            self.next_data_fair()
        }
    }

    fn next_data_fair(&mut self) -> Option<Selected> {
        loop {
            if let Some(session) = self.current {
                match self.pop_head(session, true) {
                    Popped::Frame {
                        frame,
                        done,
                        empty,
                        service_head,
                        ..
                    } => {
                        let finished = self
                            .flows
                            .get(&session)
                            .is_none_or(|flow| flow.deficit <= 0);
                        if finished || service_head || empty {
                            self.current = None;
                            self.finish_flow(session, empty, service_head);
                        }
                        return Some(Selected { frame, done });
                    }
                    Popped::Marker(marker) => {
                        self.pass_marker(marker);
                        continue;
                    }
                    Popped::Empty => {
                        self.flows.remove(&session);
                        self.current = None;
                        continue;
                    }
                }
            }
            let session = self.data.pop_front()?;
            let quantum = self.quantum();
            let Some(flow) = self.flows.get_mut(&session) else {
                continue;
            };
            if flow.queue.is_empty() {
                continue;
            }
            flow.deficit += quantum;
            if flow.deficit <= 0 {
                // The overshoot of a frame larger than the quantum is repaid
                // before this session is served again: give it the next
                // quantum instead of another frame. Every requeue adds a
                // quantum, so a lone oversize frame still makes progress.
                self.data.push_back(session);
                continue;
            }
            self.current = Some(session);
        }
    }

    /// Quantum of the next inner visit of `group`: the group budget split
    /// over its active sessions, clamped like the plain DRR quantum.
    fn group_quantum(&self, group: usize) -> i64 {
        if let Some(quantum) = self.fixed_quantum {
            return quantum;
        }
        let active = self
            .priority
            .as_ref()
            .map_or(1, |priority| priority.lanes[group].len().max(1)) as i64;
        ((GROUP_BURST[group] as i64) / active).clamp(MIN_QUANTUM as i64, MAX_QUANTUM as i64)
    }

    /// Next group of the outer round, highest urgency first. A group already
    /// served in this round is skipped until every non-empty group had a
    /// turn; empty groups cost nothing.
    fn next_group(&mut self) -> Option<usize> {
        let priority = self.priority.as_mut()?;
        if priority.visited == (1 << GROUPS) - 1 {
            priority.visited = 0;
        }
        for group in 0..GROUPS {
            if priority.visited & (1 << group) == 0 && !priority.lanes[group].is_empty() {
                return Some(group);
            }
        }
        // A lane was refilled after its visit this round: start over.
        if priority.visited != 0 {
            priority.visited = 0;
            return (0..GROUPS).find(|group| !priority.lanes[*group].is_empty());
        }
        None
    }

    /// Inner DRR of one group visit: same deficit logic as [`Self::next_data_fair`]
    /// over the group's lane.
    fn next_group_frame(&mut self, group: usize) -> Option<Selected> {
        loop {
            if let Some(session) = self.current {
                match self.pop_head(session, true) {
                    Popped::Frame {
                        frame,
                        done,
                        empty,
                        service_head,
                    } => {
                        let finished = self
                            .flows
                            .get(&session)
                            .is_none_or(|flow| flow.deficit <= 0);
                        if finished || service_head || empty {
                            self.current = None;
                            self.finish_flow(session, empty, service_head);
                        }
                        return Some(Selected { frame, done });
                    }
                    Popped::Marker(marker) => self.pass_marker(marker),
                    Popped::Empty => {
                        self.flows.remove(&session);
                        self.current = None;
                    }
                }
                continue;
            }
            let session = self.priority.as_mut()?.lanes[group].pop_front()?;
            let quantum = self.priority.as_ref().expect("priority mode").visit_quantum;
            let Some(flow) = self.flows.get_mut(&session) else {
                continue;
            };
            if flow.queue.is_empty() {
                continue;
            }
            flow.deficit += quantum;
            if flow.deficit <= 0 {
                self.priority.as_mut().expect("priority mode").lanes[group].push_back(session);
                continue;
            }
            self.current = Some(session);
        }
    }

    /// Ends the current group visit: unserved credit of the flow in progress
    /// is dropped (it was cut short by the group budget and carrying the
    /// credit into the next round would over-serve it) and the flow goes back
    /// to its group lane.
    fn end_group_visit(&mut self, group: usize) {
        if let Some(session) = self.current.take()
            && let Some(priority) = &mut self.priority
        {
            priority.lanes[group].push_back(session);
        }
        if let Some(priority) = &mut self.priority {
            priority.visiting = None;
            priority.visited |= 1 << group;
        }
    }

    /// Priority data selection: a bounded outer round over the urgency groups,
    /// each group served by the inner DRR. The high group goes first every
    /// round; the fixed lower-group budgets are what keep bulk from starving.
    ///
    /// The budget only ends a visit *between* sessions: a session already in
    /// progress finishes its DRR quantum first (at most one quantum of
    /// overshoot). Cutting it mid-quantum systematically penalized whichever
    /// session sat at the boundary, and with a FIFO lane that was always the
    /// same one (measured: 16 frames instead of 32 at 64 equal sessions).
    fn next_data_priority(&mut self) -> Option<Selected> {
        loop {
            let group = match self.priority.as_ref()?.visiting {
                Some(group) => group,
                None => {
                    let group = self.next_group()?;
                    let quantum = self.group_quantum(group);
                    let priority = self.priority.as_mut().expect("priority mode");
                    priority.visiting = Some(group);
                    priority.visit_bytes = 0;
                    priority.visit_quantum = quantum;
                    group
                }
            };
            let visit_bytes = self.priority.as_ref().expect("priority mode").visit_bytes;
            let over_budget = visit_bytes >= GROUP_BURST[group] && self.current.is_none();
            if !over_budget && let Some(selected) = self.next_group_frame(group) {
                let priority = self.priority.as_mut().expect("priority mode");
                priority.visit_bytes += selected.frame.wire_len();
                return Some(selected);
            }
            self.end_group_visit(group);
        }
    }

    /// Next frame by DRR: service lane first, one data visit after every
    /// [`SERVICE_BURST`] service frames.
    fn next(&mut self) -> Option<Selected> {
        loop {
            if self.service_credit == 0 {
                if let Some(selected) = self.next_data() {
                    self.service_credit = SERVICE_BURST;
                    return Some(selected);
                }
                if let Some(selected) = self.next_service() {
                    return Some(selected);
                }
                return None;
            }
            if let Some(selected) = self.next_service() {
                self.service_credit -= 1;
                return Some(selected);
            }
            // No service work pending: the next data visit resets the burst.
            self.service_credit = 0;
        }
    }

    /// Fails every queued frame and flush marker (writer closed).
    fn fail_all(&mut self) {
        for (_, flow) in self.flows.drain() {
            for slot in flow.queue {
                match slot {
                    Slot::Frame {
                        done: Some(done), ..
                    } => {
                        let _ = done.send(Err(closed_error()));
                    }
                    Slot::Frame { done: None, .. } => {}
                    Slot::Flush(marker) => marker.fail(),
                }
            }
        }
        self.service.clear();
        self.data.clear();
        self.current = None;
        self.queued_frames = 0;
        self.queued_bytes = 0;
        if let Some(priority) = &mut self.priority {
            for lane in &mut priority.lanes {
                lane.clear();
            }
            *priority = PriorityState::default();
        }
        for marker in std::mem::take(&mut self.ready_flushes) {
            marker.fail();
        }
    }
}

// ---------------------------------------------------------------------------
// The writer task
// ---------------------------------------------------------------------------

/// DRR mux writer: one scheduler task owns the session queues and the write
/// half; producers submit through a bounded channel.
pub struct FairWriter {
    tx: mpsc::Sender<Cmd>,
}

impl FairWriter {
    /// Starts the scheduler and the physical writer for `half`; `quantum`
    /// fixes the DRR quantum, `None` keeps it adaptive.
    pub fn spawn(half: WriteHalf<BoxedStream>, quantum: Option<usize>) -> Self {
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        tokio::spawn(run(rx, half, quantum, false));
        Self { tx }
    }

    /// Same writer with the RFC 9218 priority classes over the DRR.
    pub fn spawn_priority(half: WriteHalf<BoxedStream>, quantum: Option<usize>) -> Self {
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        tokio::spawn(run(rx, half, quantum, true));
        Self { tx }
    }
}

async fn handle(
    cmd: Cmd,
    drr: &mut Drr,
    half: &mut WriteHalf<BoxedStream>,
    flushes: &mut Vec<oneshot::Sender<io::Result<()>>>,
) -> bool {
    match cmd {
        Cmd::Frame(frame, done) => {
            drr.push_frame(frame, done);
            true
        }
        Cmd::Job { frames, done } => {
            if frames.is_empty() {
                let _ = done.send(Ok(()));
            } else {
                drr.push_job(frames, done);
            }
            true
        }
        Cmd::Flush(done) => {
            // Deferred: every flush admitted in this turn shares one marker
            // set (see `push_flush_many`).
            flushes.push(done);
            true
        }
        Cmd::Close(done) => {
            drr.fail_all();
            let _ = half.shutdown().await;
            let _ = done.send(());
            false
        }
    }
}

/// Owns the session queues and the physical half: each turn admits queued
/// commands (up to the memory bound), selects frames fairly, encodes one
/// batch and writes it.
async fn run(
    mut rx: mpsc::Receiver<Cmd>,
    mut half: WriteHalf<BoxedStream>,
    quantum: Option<usize>,
    priority: bool,
) {
    let mut drr = if priority {
        Drr::new_priority(quantum)
    } else {
        Drr::new(quantum)
    };
    let mut scratch = BytesMut::with_capacity(BATCH_BYTES);
    // Reused across batches: a fresh Vec per batch was one allocation on
    // every write turn.
    let mut dones: Vec<oneshot::Sender<io::Result<()>>> = Vec::with_capacity(BATCH_FRAMES);
    // Flushes admitted in this turn, coalesced into one marker set below.
    let mut flushes: Vec<oneshot::Sender<io::Result<()>>> = Vec::new();
    loop {
        if drr.is_empty() {
            match rx.recv().await {
                Some(cmd) => {
                    if !handle(cmd, &mut drr, &mut half, &mut flushes).await {
                        return;
                    }
                }
                None => return,
            }
        }
        while drr.queued_bytes() < QUEUE_LIMIT_BYTES {
            match rx.try_recv() {
                Ok(cmd) => {
                    if !handle(cmd, &mut drr, &mut half, &mut flushes).await {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        if !flushes.is_empty() {
            drr.push_flush_many(std::mem::take(&mut flushes));
        }

        scratch.clear();
        dones.clear();
        let mut selected = 0usize;
        while selected < BATCH_FRAMES && scratch.len() < BATCH_BYTES {
            let Some(next) = drr.next() else {
                break;
            };
            let mark = scratch.len();
            if let Err(err) = encode_out_frame(&mut scratch, &next.frame) {
                // A frame that cannot be encoded fails its waiter instead of
                // leaving half-written bytes in the batch.
                scratch.truncate(mark);
                if let Some(done) = next.done {
                    let _ = done.send(Err(io::Error::new(err.kind(), err.to_string())));
                }
                continue;
            }
            if let Some(done) = next.done {
                dones.push(done);
            }
            selected += 1;
        }
        let flushes = drr.take_ready_flushes();
        let mut result = if selected == 0 {
            Ok(())
        } else {
            half.write_all(&scratch).await
        };
        if result.is_ok() {
            result = half.flush().await;
        }
        match result {
            Ok(()) => {
                for done in dones.drain(..) {
                    let _ = done.send(Ok(()));
                }
                for marker in flushes {
                    marker.finish();
                }
            }
            Err(err) => {
                for done in dones.drain(..) {
                    let _ = done.send(Err(clone_error(&err)));
                }
                for marker in flushes {
                    marker.fail();
                }
                drr.fail_all();
                return;
            }
        }
    }
}

impl MuxWriter for FairWriter {
    async fn write(&self, frames: &[OutFrame]) -> io::Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        // One frame: no Vec, no split loop.
        if let [frame] = frames {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Frame(frame.clone(), done))
                .await
                .map_err(|_| closed_error())?;
            return rx.await.unwrap_or_else(|_| Err(closed_error()));
        }
        // The next common submission is one session's frames (a stream
        // write): one job, one completion, no waits vector.
        if frames
            .iter()
            .all(|frame| frame.session == frames[0].session)
        {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Job {
                    frames: frames.to_vec(),
                    done,
                })
                .await
                .map_err(|_| closed_error())?;
            return rx.await.unwrap_or_else(|_| Err(closed_error()));
        }
        // One job per session run: the scheduler keeps one FIFO per session,
        // so a mixed batch stays ordered per session and completes only when
        // every run is written.
        let mut waits = Vec::new();
        let mut start = 0;
        while start < frames.len() {
            let session = frames[start].session;
            let mut end = start + 1;
            while end < frames.len() && frames[end].session == session {
                end += 1;
            }
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Job {
                    frames: frames[start..end].to_vec(),
                    done,
                })
                .await
                .map_err(|_| closed_error())?;
            waits.push(rx);
            start = end;
        }
        for rx in waits {
            rx.await.unwrap_or_else(|_| Err(closed_error()))?;
        }
        Ok(())
    }

    async fn flush(&self) -> io::Result<()> {
        let (done, rx) = oneshot::channel();
        self.tx
            .send(Cmd::Flush(done))
            .await
            .map_err(|_| closed_error())?;
        rx.await.unwrap_or_else(|_| Err(closed_error()))
    }

    async fn close(&self) {
        let (done, rx) = oneshot::channel();
        if self.tx.send(Cmd::Close(done)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, DuplexStream};

    use super::*;
    use crate::mux::writer::{STATUS_END, STATUS_KEEP};

    fn data(session: u16, len: usize) -> OutFrame {
        OutFrame::data(session, Bytes::from(vec![0xAB; len]))
    }

    fn end(session: u16) -> OutFrame {
        OutFrame::end(session)
    }

    fn done_pair() -> (
        oneshot::Sender<io::Result<()>>,
        oneshot::Receiver<io::Result<()>>,
    ) {
        oneshot::channel()
    }

    /// Pops frames until `count` frames were returned, passing markers.
    fn take(drr: &mut Drr, count: usize) -> Vec<(u16, usize)> {
        let mut out = Vec::new();
        while out.len() < count {
            let Some(selected) = drr.next() else { break };
            out.push((selected.frame.session, selected.frame.payload.len()));
        }
        out
    }

    fn bytes_by_session(selected: &[(u16, usize)]) -> HashMap<u16, usize> {
        let mut map = HashMap::new();
        for (session, len) in selected {
            *map.entry(*session).or_insert(0) += len;
        }
        map
    }

    #[test]
    fn equal_demand_gets_equal_bytes() {
        let mut drr = Drr::new(None);
        for _ in 0..64 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(1, 1024)], done);
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(2, 1024)], done);
        }
        let selected = take(&mut drr, 32);
        let bytes = bytes_by_session(&selected);
        let one = bytes[&1];
        let two = bytes[&2];
        assert!(
            one.abs_diff(two) <= QUANTUM_BYTES,
            "sessions diverged: {one} vs {two}"
        );
    }

    #[test]
    fn small_frames_are_not_starved_by_large_ones() {
        let mut drr = Drr::new(None);
        for _ in 0..512 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(1, 8 * 1024)], done);
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(2, 128)], done);
        }
        let selected = take(&mut drr, 400);
        let bytes = bytes_by_session(&selected);
        let small = bytes.get(&2).copied().unwrap_or(0);
        let large = bytes.get(&1).copied().unwrap_or(0);
        assert!(small > 0, "small session never served");
        // Byte-fair DRR: the 8 KiB frames overshoot by at most one frame per
        // round, the ratio stays bounded (FIFO would be ~64:1).
        assert!(
            large <= small * 8,
            "small session starved: {small} vs {large}"
        );
    }

    #[test]
    fn service_frame_jumps_ahead_of_bulk_backlog() {
        let mut drr = Drr::new(None);
        for _ in 0..64 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(1, 8 * 1024)], done);
        }
        let (done, _rx) = done_pair();
        drr.push_job(vec![end(2)], done);

        // The End of session 2 must be served within one service burst even
        // though session 1 has a long backlog.
        let first = (0..SERVICE_BURST + 2).find_map(|_| {
            let selected = drr.next()?;
            (selected.frame.session == 2).then_some(())
        });
        assert!(first.is_some(), "End waited behind the bulk backlog");
    }

    #[test]
    fn data_still_progresses_behind_a_service_flood() {
        let mut drr = Drr::new(None);
        // Many sessions with an End at the head: the service lane is never
        // empty.
        for session in 10..200 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![end(session)], done);
        }
        let (done, _rx) = done_pair();
        drr.push_job(vec![data(1, 1024)], done);

        let selected = take(&mut drr, SERVICE_BURST * 3);
        assert!(
            selected.iter().any(|(session, _)| *session == 1),
            "data starved by the service lane"
        );
    }

    #[test]
    fn per_session_order_is_submission_order() {
        let mut drr = Drr::new(None);
        for index in 0..32u8 {
            let (done, _rx) = done_pair();
            drr.push_job(
                vec![OutFrame::data(
                    7,
                    Bytes::from(vec![index; 64 + index as usize]),
                )],
                done,
            );
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(3, 512)], done);
        }
        let mut expected = 0u8;
        let mut seen = 0;
        while let Some(selected) = drr.next() {
            if selected.frame.session != 7 {
                continue;
            }
            assert_eq!(selected.frame.payload[0], expected);
            expected += 1;
            seen += 1;
        }
        assert_eq!(seen, 32);
    }

    #[test]
    fn flush_waits_for_frames_queued_before_it() {
        let mut drr = Drr::new(None);
        for _ in 0..4 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(1, 1024)], done);
        }
        let (flush_done, mut flush_rx) = done_pair();
        drr.push_flush_many(vec![flush_done]);

        let (done, _rx) = done_pair();
        drr.push_job(vec![data(1, 1024)], done);

        // The four frames before the marker must all be selected before the
        // flush resolves; the fifth frame is behind it in the same session.
        for served in 0..4 {
            let selected = drr.next().expect("queued frame");
            assert_eq!(selected.frame.session, 1);
            assert!(
                flush_rx.try_recv().is_err(),
                "flush resolved after {served} of 4 frames"
            );
        }
        let selected = drr.next().expect("marker or fifth frame");
        assert_eq!(selected.frame.session, 1);
        let ready = drr.take_ready_flushes();
        assert_eq!(ready.len(), 1);
        for marker in ready {
            marker.finish();
        }
        assert!(matches!(flush_rx.try_recv(), Ok(Ok(()))));
    }

    #[test]
    fn flush_of_an_empty_scheduler_resolves_immediately() {
        let mut drr = Drr::new(None);
        let (flush_done, mut flush_rx) = done_pair();
        drr.push_flush_many(vec![flush_done]);
        assert!(matches!(flush_rx.try_recv(), Ok(Ok(()))));
    }

    /// Jain fairness index of the byte shares: 1 is perfectly fair.
    fn jain(shares: &[f64]) -> f64 {
        let sum: f64 = shares.iter().sum();
        let squares: f64 = shares.iter().map(|share| share * share).sum();
        sum * sum / (shares.len() as f64 * squares)
    }

    /// A frame much larger than the quantum must repay its overshoot: the
    /// heavy session cannot be served one frame per round.
    #[test]
    fn frame_much_larger_than_quantum_stays_fair() {
        let mut drr = Drr::new(Some(1024));
        for _ in 0..512 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(1, 64 * 1024)], done);
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(2, 1024)], done);
        }
        // Stop before either backlog drains: the totals of a finite backlog
        // say nothing about fairness.
        let selected = take(&mut drr, 256);
        let bytes = bytes_by_session(&selected);
        let heavy = bytes.get(&1).copied().unwrap_or(0) as f64;
        let light = bytes.get(&2).copied().unwrap_or(0) as f64;
        let fairness = jain(&[heavy, light]);
        eprintln!("fixed quantum: Jain {fairness:.4}: heavy {heavy} B vs light {light} B");
        assert!(
            fairness > 0.99,
            "Jain {fairness:.4}: heavy {heavy} B vs light {light} B"
        );
    }

    /// Same with the adaptive quantum: the share of a session must not
    /// depend on its frame size.
    #[test]
    fn adaptive_quantum_keeps_large_frames_fair() {
        let mut drr = Drr::new(None);
        for _ in 0..512 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(1, 64 * 1024)], done);
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(2, 1024)], done);
        }
        let selected = take(&mut drr, 256);
        let bytes = bytes_by_session(&selected);
        let heavy = bytes.get(&1).copied().unwrap_or(0) as f64;
        let light = bytes.get(&2).copied().unwrap_or(0) as f64;
        let fairness = jain(&[heavy, light]);
        eprintln!("adaptive quantum: Jain {fairness:.4}: heavy {heavy} B vs light {light} B");
        assert!(
            fairness > 0.99,
            "Jain {fairness:.4}: heavy {heavy} B vs light {light} B"
        );
    }

    #[test]
    fn oversized_frame_does_not_stall_the_flow() {
        // A frame larger than the quantum goes out immediately and the
        // session's deficit is repaid by the next rounds.
        let mut drr = Drr::new(Some(1024));
        let (done, _rx) = done_pair();
        drr.push_job(vec![data(1, 4096)], done);
        let (done, _rx) = done_pair();
        drr.push_job(vec![data(2, 1024)], done);

        let selected = take(&mut drr, 6);
        let bytes = bytes_by_session(&selected);
        assert_eq!(bytes.get(&1).copied().unwrap_or(0), 4096);
        assert!(bytes.get(&2).copied().unwrap_or(0) >= 1024);
    }

    /// Deterministic PRNG for the randomized invariant test (xorshift64).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// One pending flush: per session, the number of frames queued before its
    /// marker, and the receiver that resolves when every marker passed.
    type PendingFlush = (Vec<(u16, usize)>, oneshot::Receiver<io::Result<()>>);

    /// Randomized workloads against the discipline itself: every queued frame
    /// is delivered exactly once and per session in submission order, the byte
    /// and frame counters equal the queued model at every step, a flush marker
    /// resolves only after every frame queued before it, and a scheduler that
    /// reports `is_empty` never hides a phantom flow, so `next()` returning
    /// `None` implies the model drained.
    #[test]
    fn random_workloads_keep_the_discipline_invariants() {
        let lengths = [1usize, 7, 64, 1024, 4096, 8192, 65_535];
        for priority in [false, true] {
            for seed in 1..=40u64 {
                let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.wrapping_mul(0xd1b5_4a32_d192_ed03));
                let mut drr = if priority {
                    Drr::new_priority(None)
                } else {
                    Drr::new(None)
                };
                let sessions = 1 + rng.below(8) as u16;
                let mut model: HashMap<u16, std::collections::VecDeque<usize>> = HashMap::new();
                let mut queued_bytes = 0usize;
                let mut queued_frames = 0usize;
                let mut pushed_count: HashMap<u16, usize> = HashMap::new();
                let mut popped_count: HashMap<u16, usize> = HashMap::new();
                let mut total_pushed = 0usize;
                let mut total_popped = 0usize;
                let mut flushes: Vec<PendingFlush> = Vec::new();
                let mut resolved: Vec<bool> = Vec::new();

                for step in 0..600 {
                    if rng.below(3) != 0 {
                        let session = 1 + rng.below(sessions as usize) as u16;
                        if rng.below(10) == 0 {
                            let waiting: Vec<(u16, usize)> = model
                                .iter()
                                .filter(|(_, queue)| !queue.is_empty())
                                .map(|(session, _)| (*session, pushed_count[session]))
                                .collect();
                            let (done, rx) = done_pair();
                            drr.push_flush_many(vec![done]);
                            flushes.push((waiting, rx));
                            resolved.push(false);
                        } else {
                            let frames = 1 + rng.below(3);
                            let mut batch = Vec::with_capacity(frames);
                            for _ in 0..frames {
                                let len = lengths[rng.below(lengths.len())];
                                let frame = data(session, len);
                                queued_bytes += frame.wire_len();
                                queued_frames += 1;
                                model.entry(session).or_default().push_back(len);
                                *pushed_count.entry(session).or_default() += 1;
                                total_pushed += 1;
                                batch.push(frame);
                            }
                            let (done, _rx) = done_pair();
                            drr.push_job(batch, done);
                        }
                    } else if let Some(selected) = drr.next() {
                        let session = selected.frame.session;
                        let queue = model
                            .get_mut(&session)
                            .expect("a selected session was queued in the model");
                        let expected = queue.pop_front().expect("a queued frame is selected");
                        assert_eq!(
                            expected,
                            selected.frame.payload.len(),
                            "per-session FIFO (priority={priority}, seed={seed}, step={step})"
                        );
                        queued_bytes -= selected.frame.wire_len();
                        queued_frames -= 1;
                        *popped_count.entry(session).or_default() += 1;
                        total_popped += 1;
                    } else {
                        assert!(
                            model.values().all(|queue| queue.is_empty()),
                            "next() returned None with work left (priority={priority}, seed={seed}, step={step})"
                        );
                    }
                    assert_eq!(
                        drr.queued_bytes(),
                        queued_bytes,
                        "byte accounting (priority={priority}, seed={seed}, step={step})"
                    );
                    assert_eq!(drr.queued_frames, queued_frames);
                    for (index, (waiting, rx)) in flushes.iter_mut().enumerate() {
                        if resolved[index] {
                            continue;
                        }
                        match rx.try_recv() {
                            Ok(Ok(())) => {
                                for (session, count) in waiting {
                                    assert!(
                                        popped_count.get(session).copied().unwrap_or(0) >= *count,
                                        "flush resolved before session {session} served {count} frames"
                                    );
                                }
                                resolved[index] = true;
                            }
                            Ok(Err(err)) => panic!("flush failed: {err}"),
                            Err(oneshot::error::TryRecvError::Empty) => {}
                            Err(oneshot::error::TryRecvError::Closed) => {
                                panic!("flush marker dropped without resolving")
                            }
                        }
                    }
                }

                // Drain: nothing may be lost or stuck behind a marker.
                while let Some(selected) = drr.next() {
                    let session = selected.frame.session;
                    let queue = model.get_mut(&session).expect("drain session");
                    assert_eq!(queue.pop_front(), Some(selected.frame.payload.len()));
                    total_popped += 1;
                }
                assert!(
                    model.values().all(|queue| queue.is_empty()),
                    "scheduler stopped with queued frames (priority={priority}, seed={seed})"
                );
                assert_eq!(total_popped, total_pushed);
                assert!(drr.is_empty(), "phantom flow keeps the scheduler alive");
                assert_eq!(drr.queued_bytes(), 0);
                // The writer resolves the markers the discipline handed over.
                for marker in drr.take_ready_flushes() {
                    marker.finish();
                }
                for (index, (_, rx)) in flushes.iter_mut().enumerate() {
                    if resolved[index] {
                        continue;
                    }
                    match rx.try_recv() {
                        Ok(result) => result.expect("flush result"),
                        Err(oneshot::error::TryRecvError::Closed) => {
                            panic!("flush marker dropped without resolving")
                        }
                        Err(oneshot::error::TryRecvError::Empty) => {
                            panic!("flush never resolved (priority={priority}, seed={seed})")
                        }
                    }
                }
            }
        }
    }

    /// With every session backlogged and equal demand, a long run serves equal
    /// bytes per session (Jain≈1) and no session waits longer than a bounded
    /// number of selections.
    #[test]
    fn saturated_equal_demand_is_fair_and_bounded() {
        for priority in [false, true] {
            let mut drr = if priority {
                Drr::new_priority(None)
            } else {
                Drr::new(None)
            };
            let n = 8u16;
            for session in 1..=n {
                for _ in 0..64 {
                    let (done, _rx) = done_pair();
                    drr.push_job(vec![data(session, 1024)], done);
                }
            }
            let mut served: HashMap<u16, usize> = HashMap::new();
            let mut last: HashMap<u16, usize> = HashMap::new();
            let mut max_gap = 0usize;
            for index in 0..(64 * n as usize) {
                let selected = drr.next().expect("saturated backlog never drains");
                let session = selected.frame.session;
                *served.entry(session).or_default() += selected.frame.payload.len();
                if let Some(previous) = last.insert(session, index) {
                    max_gap = max_gap.max(index - previous);
                }
            }
            let shares: Vec<f64> = (1..=n).map(|s| served[&s] as f64).collect();
            let fairness = jain(&shares);
            eprintln!(
                "saturated priority={priority}: Jain {fairness:.5}, max gap {max_gap}, shares {shares:?}"
            );
            assert!(fairness > 0.999, "Jain {fairness:.5}: {shares:?}");
            assert!(
                max_gap <= 4 * n as usize * 8,
                "a session waited {max_gap} selections"
            );
        }
    }

    /// Every scale the mux actually sees: 1, 2, 64 and 512 saturated sessions
    /// of equal demand. Jain must stay at 1 and no session may wait longer
    /// than a bounded number of selections (no starvation).
    #[test]
    fn saturated_equal_demand_is_fair_at_every_scale() {
        for priority in [false, true] {
            for n in [1u16, 2, 64, 512] {
                let backlog = 64usize;
                let mut drr = if priority {
                    Drr::new_priority(None)
                } else {
                    Drr::new(None)
                };
                for session in 1..=n {
                    for _ in 0..backlog {
                        let (done, _rx) = done_pair();
                        drr.push_job(vec![data(session, 512)], done);
                    }
                }
                // Stop halfway: the totals of a draining backlog say nothing
                // about fairness.
                let window = n as usize * backlog / 2;
                let mut served: HashMap<u16, usize> = HashMap::new();
                let mut last: HashMap<u16, usize> = HashMap::new();
                let mut max_gap = 0usize;
                for index in 0..window {
                    let selected = drr.next().expect("saturated backlog never drains");
                    let session = selected.frame.session;
                    *served.entry(session).or_default() += selected.frame.payload.len();
                    if let Some(previous) = last.insert(session, index) {
                        max_gap = max_gap.max(index - previous);
                    }
                }
                let shares: Vec<f64> = (1..=n)
                    .map(|session| served.get(&session).copied().unwrap_or(0) as f64)
                    .collect();
                let fairness = jain(&shares);
                eprintln!(
                    "saturated n={n} priority={priority}: Jain {fairness:.5}, max gap {max_gap}"
                );
                assert!(
                    fairness > 0.999,
                    "Jain {fairness:.5} at {n} sessions (priority={priority})"
                );
                assert!(
                    max_gap <= 12 * n as usize,
                    "a session waited {max_gap} selections at {n} (priority={priority})"
                );
            }
        }
    }

    /// Closing the writer fails every queued frame and every pending flush
    /// marker exactly once, and the scheduler then reports empty: nothing is
    /// left waiting on a oneshot that will never resolve.
    #[test]
    fn close_fails_every_queued_frame_and_marker() {
        let mut drr = Drr::new_priority(None);
        let mut frame_waits = Vec::new();
        for session in 1..=8u16 {
            for index in 0..4 {
                let (done, rx) = done_pair();
                let frame = match index % 3 {
                    0 => data(session, 256),
                    1 => data(session, 8 * 1024),
                    _ => end(session),
                };
                drr.push_job(vec![frame], done);
                frame_waits.push(rx);
            }
        }
        let (flush_done, mut flush_rx) = done_pair();
        drr.push_flush_many(vec![flush_done]);

        drr.fail_all();

        for (index, mut rx) in frame_waits.into_iter().enumerate() {
            match rx.try_recv() {
                Ok(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "frame {index}"),
                other => panic!("frame {index} not failed: {other:?}"),
            }
        }
        assert!(
            matches!(flush_rx.try_recv(), Ok(Err(_))),
            "flush not failed"
        );
        assert!(drr.is_empty(), "failed scheduler must be empty");
        assert_eq!(drr.queued_bytes(), 0);
        assert!(drr.next().is_none(), "no frame may be selected after close");
    }

    /// Mixed classes at scale: many interactive sessions next to many bulk
    /// ones. Bulk keeps its reserved share of the wire (never starved), and
    /// the bulk lane rotates: every bulk session is served once before any is
    /// served twice, so no session is left behind while another repeats.
    #[test]
    fn priority_mixed_classes_at_scale_reserve_bulk_and_rotate() {
        let mut drr = Drr::new_priority(None);
        let high: u16 = 64;
        let bulk: u16 = 64;
        for session in 1..=high {
            enqueue_as(&mut drr, session, HIGH, 600);
        }
        for session in 1000..(1000 + bulk) {
            enqueue_as(&mut drr, session, BACKGROUND, 64);
        }
        let selected = take(&mut drr, 10_000);
        let bytes = bytes_by_session(&selected);
        let high_bytes: u64 = (1..=high)
            .map(|session| bytes.get(&session).copied().unwrap_or(0) as u64)
            .sum();
        let bulk_bytes: u64 = (1000..(1000 + bulk))
            .map(|session| bytes.get(&session).copied().unwrap_or(0) as u64)
            .sum();
        let share = bulk_bytes as f64 / (bulk_bytes + high_bytes) as f64;
        eprintln!("mixed at scale: bulk share {share:.3}");
        // Group budgets are 64 KiB high / 8 KiB bulk (the normal group is
        // empty): the reserve is 1/9 of the wire.
        assert!(
            (0.05..0.2).contains(&share),
            "bulk share {share:.3} outside the reserved region"
        );
        let mut bulk_served: Vec<u16> = (1000..(1000 + bulk))
            .filter(|session| bytes.get(session).copied().unwrap_or(0) > 0)
            .collect();
        let served_frames: usize = bulk_served
            .iter()
            .map(|session| bytes[session] / class_len(BACKGROUND))
            .sum();
        bulk_served.sort_unstable();
        assert_eq!(
            bulk_served.len(),
            served_frames.min(bulk as usize),
            "a bulk session repeated before every one was served"
        );
    }

    /// Reads one encoded frame from the wire.
    async fn read_wire(server: &mut DuplexStream) -> Option<(u16, u8, Bytes)> {
        let meta_len = usize::from(server.read_u16().await.ok()?);
        let mut meta = vec![0u8; meta_len];
        server.read_exact(&mut meta).await.ok()?;
        let session = u16::from_be_bytes([meta[0], meta[1]]);
        let status = meta[2];
        let payload = if meta[3] & OPTION_DATA != 0 {
            let len = usize::from(server.read_u16().await.ok()?);
            let mut data = vec![0u8; len];
            server.read_exact(&mut data).await.ok()?;
            Bytes::from(data)
        } else {
            Bytes::new()
        };
        Some((session, status, payload))
    }

    #[tokio::test]
    async fn writer_interleaves_sessions_and_keeps_their_order() {
        let (client, mut server) = tokio::io::duplex(1024 * 1024);
        let client: BoxedStream = Box::new(client);
        let (read_half, write_half) = tokio::io::split(client);
        drop(read_half);
        let writer = FairWriter::spawn(write_half, None);

        let bulk = async {
            for index in 0..40u8 {
                writer
                    .write(&[OutFrame::data(1, Bytes::from(vec![index; 4096]))])
                    .await
                    .expect("bulk write");
            }
        };
        let light = async {
            for index in 0..40u8 {
                writer
                    .write(&[OutFrame::data(2, Bytes::from(vec![index; 64]))])
                    .await
                    .expect("light write");
            }
        };
        tokio::join!(bulk, light);
        writer.close().await;

        let mut next_bulk = 0u8;
        let mut next_light = 0u8;
        let mut bulk_run = 0usize;
        let mut max_bulk_run = 0usize;
        let mut light_seen = 0usize;
        while let Some((session, status, payload)) = read_wire(&mut server).await {
            assert_eq!(status, STATUS_KEEP);
            if session == 1 {
                assert_eq!(payload[0], next_bulk);
                next_bulk += 1;
                bulk_run += 1;
            } else {
                assert_eq!(session, 2);
                assert_eq!(payload[0], next_light);
                next_light += 1;
                light_seen += 1;
                bulk_run = 0;
            }
            max_bulk_run = max_bulk_run.max(bulk_run);
            if next_bulk == 40 && next_light == 40 {
                break;
            }
        }
        assert_eq!((next_bulk, next_light), (40, 40));
        assert!(light_seen == 40);
        // HOL would write all 40 bulk frames before the first light one.
        assert!(
            max_bulk_run < 10,
            "bulk session monopolized the wire: {max_bulk_run} frames in a row"
        );
    }

    #[tokio::test]
    async fn writer_survives_a_closed_receiver_as_an_error() {
        let (client, server) = tokio::io::duplex(8 * 1024);
        let client: BoxedStream = Box::new(client);
        let (read_half, write_half) = tokio::io::split(client);
        drop(read_half);
        let writer = FairWriter::spawn(write_half, None);
        drop(server);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            writer.write(&[OutFrame::data(1, Bytes::from_static(b"hello"))]),
        )
        .await
        .expect("write must not hang");
        assert!(result.is_err());
    }

    #[test]
    fn scheduler_flag_selects_a_writer_and_defaults_to_priority() {
        assert_eq!(MuxScheduler::parse("drr"), MuxScheduler::Drr);
        assert_eq!(MuxScheduler::parse(" DRR "), MuxScheduler::Drr);
        assert_eq!(MuxScheduler::parse("fair"), MuxScheduler::Drr);
        assert_eq!(MuxScheduler::parse("priority"), MuxScheduler::Priority);
        assert_eq!(MuxScheduler::parse(" PRIO "), MuxScheduler::Priority);
        assert_eq!(MuxScheduler::parse("9218"), MuxScheduler::Priority);
        assert_eq!(MuxScheduler::parse("fifo"), MuxScheduler::Fifo);
        // A typo must not silently change the discipline: unknown values keep
        // the default instead of falling into a different writer.
        assert_eq!(MuxScheduler::parse("nonsense"), MuxScheduler::Priority);
        assert_eq!(MuxScheduler::parse(""), MuxScheduler::Priority);
        assert_eq!(MuxScheduler::default(), MuxScheduler::Priority);
    }

    // -----------------------------------------------------------------------
    // Priority classes
    // -----------------------------------------------------------------------

    // Group indices: 0 latency-sensitive, 1 normal, 2 bulk.
    const HIGH: usize = 0;
    const NORMAL: usize = 1;
    const BACKGROUND: usize = 2;

    /// Frame length that [`group_of`] classifies into `group`: the discipline
    /// tests drive the same static classifier as production, so they cannot
    /// drift apart from it.
    fn class_len(group: usize) -> usize {
        match group {
            HIGH => 256,
            NORMAL => 3 * 1024,
            _ => 8 * 1024,
        }
    }

    /// Enqueues `frames` frames of the class `group` for `session` through the
    /// production enqueue path (no classifier bypass).
    fn enqueue_as(drr: &mut Drr, session: u16, group: usize, frames: usize) {
        for _ in 0..frames {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(session, class_len(group))], done);
        }
    }

    #[test]
    fn priority_serves_interactive_before_bulk() {
        let mut drr = Drr::new_priority(None);
        for session in 1..=16u16 {
            enqueue_as(&mut drr, session, BACKGROUND, 64);
        }
        for session in 100..104u16 {
            enqueue_as(&mut drr, session, HIGH, 1);
        }
        let selected = take(&mut drr, 8);
        let first_bulk = selected.iter().position(|(session, _)| *session < 100);
        assert_eq!(
            first_bulk,
            Some(4),
            "the four interactive frames must precede bulk: {selected:?}"
        );
    }

    #[test]
    fn priority_reserves_a_share_for_bulk() {
        let mut drr = Drr::new_priority(None);
        // Enough backlog on both sides that neither drains: the steady-state
        // split of the outer round.
        for session in 100..104u16 {
            enqueue_as(&mut drr, session, HIGH, 15_000);
        }
        for session in 1..=16u16 {
            enqueue_as(&mut drr, session, BACKGROUND, 64);
        }
        let selected = take(&mut drr, 40_000);
        let bytes = bytes_by_session(&selected);
        let bulk: u64 = (1..=16)
            .map(|session| bytes.get(&session).copied().unwrap_or(0) as u64)
            .sum();
        let total: u64 = bytes.values().map(|&value| value as u64).sum();
        let share = bulk as f64 / total as f64;
        eprintln!("priority: bulk share {share:.3}, per-session {bytes:?}");
        // 8 KiB for bulk per 64+8 KiB round is 1/9 of the wire; visits cost
        // one frame of overshoot, so the share stays in the same region.
        assert!(
            (0.05..0.16).contains(&share),
            "bulk share {share:.3} out of the reserved region"
        );
        let shares: Vec<f64> = (1..=16)
            .map(|session| bytes.get(&session).copied().unwrap_or(0) as f64)
            .collect();
        let fairness = jain(&shares);
        eprintln!("priority: Jain among bulk {fairness:.4}");
        assert!(
            fairness > 0.99,
            "bulk sessions diverged: Jain {fairness:.4}"
        );
    }

    #[test]
    fn priority_is_fair_among_interactive_flows() {
        let mut drr = Drr::new_priority(None);
        for session in 100..108u16 {
            enqueue_as(&mut drr, session, HIGH, 2_000);
        }
        let selected = take(&mut drr, 10_000);
        let bytes = bytes_by_session(&selected);
        let shares: Vec<f64> = (100..108)
            .map(|session| bytes.get(&session).copied().unwrap_or(0) as f64)
            .collect();
        let fairness = jain(&shares);
        eprintln!("priority: Jain among interactive {fairness:.4}: {shares:?}");
        assert!(
            fairness > 0.99,
            "interactive sessions diverged: {fairness:.4}"
        );
    }

    #[test]
    fn priority_keeps_per_session_order() {
        let mut drr = Drr::new_priority(None);
        for index in 0..64u8 {
            let (done, _rx) = done_pair();
            drr.push_job(
                vec![OutFrame::data(
                    7,
                    Bytes::from(vec![index; 64 + index as usize]),
                )],
                done,
            );
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(3, 512)], done);
        }
        let mut expected = 0u8;
        let mut seen = 0;
        while let Some(selected) = drr.next() {
            if selected.frame.session != 7 {
                continue;
            }
            assert_eq!(selected.frame.payload[0], expected);
            expected += 1;
            seen += 1;
        }
        assert_eq!(seen, 64);
    }

    #[test]
    fn priority_flush_still_waits_for_frames_queued_before_it() {
        let mut drr = Drr::new_priority(None);
        for _ in 0..4 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(1, 1024)], done);
        }
        let (flush_done, mut flush_rx) = done_pair();
        drr.push_flush_many(vec![flush_done]);
        let (done, _rx) = done_pair();
        drr.push_job(vec![data(1, 1024)], done);

        for served in 0..4 {
            let selected = drr.next().expect("queued frame");
            assert_eq!(selected.frame.session, 1);
            assert!(
                flush_rx.try_recv().is_err(),
                "flush resolved after {served} of 4 frames"
            );
        }
        let selected = drr.next().expect("marker or fifth frame");
        assert_eq!(selected.frame.session, 1);
        let ready = drr.take_ready_flushes();
        assert_eq!(ready.len(), 1);
        for marker in ready {
            marker.finish();
        }
        assert!(matches!(flush_rx.try_recv(), Ok(Ok(()))));
    }

    /// A marker queued behind a control frame: the control frame is served
    /// from the service lane, and the marker behind it must still be reached
    /// and resolved instead of stranding the session.
    #[test]
    fn marker_behind_a_service_frame_still_resolves() {
        for trailing_frames in [0usize, 1] {
            let mut drr = Drr::new_priority(None);
            let (done, _rx) = done_pair();
            drr.push_job(vec![end(1)], done);
            let (flush_done, mut flush_rx) = done_pair();
            drr.push_flush_many(vec![flush_done]);
            if trailing_frames > 0 {
                let (done, _rx) = done_pair();
                drr.push_job(vec![data(1, 512)], done);
            }
            let mut resolved = false;
            for _ in 0..16 {
                let _ = drr.next();
                for marker in drr.take_ready_flushes() {
                    marker.finish();
                }
                if let Ok(result) = flush_rx.try_recv() {
                    result.expect("flush result");
                    resolved = true;
                    break;
                }
            }
            assert!(
                resolved,
                "flush never resolved (trailing={trailing_frames})"
            );
        }
    }

    #[test]
    fn priority_service_frame_jumps_ahead_of_bulk_backlog() {
        let mut drr = Drr::new_priority(None);
        for _ in 0..64 {
            let (done, _rx) = done_pair();
            drr.push_job(vec![data(1, 8 * 1024)], done);
        }
        let (done, _rx) = done_pair();
        drr.push_job(vec![end(2)], done);
        let first = (0..SERVICE_BURST + 2).find_map(|_| {
            let selected = drr.next()?;
            (selected.frame.session == 2).then_some(())
        });
        assert!(first.is_some(), "End waited behind the bulk backlog");
    }

    /// The class of a frame is a pure function of the frame: thresholds are
    /// inclusive, control frames never take a data lane, and repetition
    /// cannot flip the answer (no clock, no rate window, no session history).
    #[test]
    fn static_classification_is_a_pure_function_of_the_frame() {
        assert_eq!(group_of(&data(1, 1)), HIGH);
        assert_eq!(group_of(&data(1, SMALL_FRAME)), HIGH);
        assert_eq!(group_of(&data(1, SMALL_FRAME + 1)), NORMAL);
        assert_eq!(group_of(&data(1, LARGE_FRAME - 1)), NORMAL);
        assert_eq!(group_of(&data(1, LARGE_FRAME)), BACKGROUND);
        assert_eq!(group_of(&data(1, 64 * 1024)), BACKGROUND);
        assert_eq!(group_of(&end(1)), NORMAL);
        let frame = data(7, 512);
        let first = group_of(&frame);
        for _ in 0..1_000 {
            assert_eq!(group_of(&frame), first);
        }
    }

    #[tokio::test]
    async fn priority_writer_writes_in_order() {
        let (client, mut server) = tokio::io::duplex(8 * 1024);
        let client: BoxedStream = Box::new(client);
        let (read_half, write_half) = tokio::io::split(client);
        drop(read_half);
        let writer = SelectedWriter::spawn(write_half, MuxScheduler::Priority, None);
        writer
            .write(&[data(1, 100), data(1, 50), end(1)])
            .await
            .expect("priority write");
        let (session, status, payload) = read_wire(&mut server).await.expect("frame");
        assert_eq!((session, status, payload.len()), (1, STATUS_KEEP, 100));
        let (session, status, payload) = read_wire(&mut server).await.expect("frame");
        assert_eq!((session, status, payload.len()), (1, STATUS_KEEP, 50));
        let (session, status, _) = read_wire(&mut server).await.expect("frame");
        assert_eq!((session, status), (1, STATUS_END));
        writer.close().await;
    }

    #[tokio::test]
    async fn selected_writer_fifo_still_writes() {
        let (client, mut server) = tokio::io::duplex(8 * 1024);
        let client: BoxedStream = Box::new(client);
        let (read_half, write_half) = tokio::io::split(client);
        drop(read_half);
        let writer = SelectedWriter::spawn(write_half, MuxScheduler::Fifo, None);
        writer.write(&[data(1, 100)]).await.expect("fifo write");
        let (session, status, payload) = read_wire(&mut server).await.expect("frame");
        assert_eq!(session, 1);
        assert_eq!(status, STATUS_KEEP);
        assert_eq!(payload.len(), 100);
        writer.close().await;
    }

    #[tokio::test]
    async fn selected_writer_drr_writes() {
        let (client, mut server) = tokio::io::duplex(8 * 1024);
        let client: BoxedStream = Box::new(client);
        let (read_half, write_half) = tokio::io::split(client);
        drop(read_half);
        let writer = SelectedWriter::spawn(write_half, MuxScheduler::Drr, None);
        writer
            .write(&[data(1, 100), end(1)])
            .await
            .expect("drr write");
        let (session, status, _) = read_wire(&mut server).await.expect("frame");
        assert_eq!((session, status), (1, STATUS_KEEP));
        let (session, status, _) = read_wire(&mut server).await.expect("frame");
        assert_eq!((session, status), (1, STATUS_END));
        writer.close().await;
    }
}
