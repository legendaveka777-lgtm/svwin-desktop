//! Deterministic fuzz of the VMess header parse/decrypt path.
//!
//! The VMess outbound only *encodes* the request header; the untrusted input it
//! parses is the server response: the AEAD-sealed response header and the
//! authenticated record framing that follows it
//! ([`VmessStream::poll_read_inner`]). This test feeds short, truncated, random
//! and mutated buffers through that path and asserts that it never panics,
//! always fails with a bounded `io::Error` for forged input, and keeps its
//! buffers bounded by the protocol limits (a `u16` length, so at most ~64 KiB,
//! never an attacker-chosen allocation).
//!
//! The generator is the inline xorshift64 used by `svwin-proto`'s config fuzz:
//! a fixed seed, no external fuzzer, so a failure reproduces from the iteration
//! number in the panic message.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update};
use tokio::io::{AsyncRead, ReadBuf};

use super::{Aead, Cipher, ReadState, Records, VmessStream, kdf, kdf16, nonce12, sha256_16};

/// Fixed non-zero xorshift64 seed: reruns always generate the same corpus.
const SEED: u64 = 0x5EED_1234_ABCD_0315;
/// Enough mutations to cover the state machine; the wall-clock guard below
/// is only a hang detector, not a performance gate.
const ITERATIONS: usize = 100_000;
/// Session keys of the request whose response is parsed.
const REQUEST_KEY: [u8; 16] = [0x11; 16];
const REQUEST_IV: [u8; 16] = [0x22; 16];
const MARKER: u8 = 0x42;
/// Upper bound of any parser buffer: the record length is a `u16`, and
/// `poll_fill` reads in 8 KiB chunks, so 65535 + 8192 bytes plus slack.
const MAX_BUFFER: usize = 256 * 1024;

/// Deterministic xorshift64 PRNG (Marsaglia, 64-bit variant).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift64 needs a non-zero seed");
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut state = self.0;
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        self.0 = state;
        state
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

/// Serves a fixed buffer, optionally in small chunks, then EOF. It records how
/// many bytes the parser asked for so a read-ahead cannot go unnoticed.
struct FuzzReader {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
    served: usize,
}

impl AsyncRead for FuzzReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let remaining = this.data.len() - this.pos;
        if remaining == 0 || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let take = remaining.min(buf.remaining()).min(this.chunk.max(1));
        buf.put_slice(&this.data[this.pos..this.pos + take]);
        this.pos += take;
        this.served += take;
        Poll::Ready(Ok(()))
    }
}

/// What one parse run did, used to assert boundedness and non-vacuity.
#[derive(Debug, Default)]
struct Outcome {
    /// `InvalidData`/`UnexpectedEof` when the parser rejected the input.
    error: Option<io::ErrorKind>,
    /// Plaintext handed to the caller before the error or EOF.
    bytes: usize,
    /// Polls spent on this input.
    steps: usize,
    /// High-water marks of the parser's internal buffers.
    raw: usize,
    plain: usize,
    capacity: usize,
    /// Bytes the reader handed out.
    served: usize,
}

/// Seals a response header the way a server would, with the session keys the
/// request carried.
fn seal_response_header(header: &[u8]) -> Vec<u8> {
    let response_key = sha256_16(&REQUEST_KEY);
    let response_iv = sha256_16(&REQUEST_IV);
    let mut length = u16::try_from(header.len())
        .expect("response header fits u16")
        .to_be_bytes()
        .to_vec();
    let key = kdf16(&response_key, &[b"AEAD Resp Header Len Key"]);
    let nonce = kdf(&response_iv, &[b"AEAD Resp Header Len IV"]);
    Aead::new(Cipher::Aes128Gcm, &key)
        .seal(&nonce12(&nonce), &[], &mut length)
        .expect("seal response length");
    let mut sealed = header.to_vec();
    let key = kdf16(&response_key, &[b"AEAD Resp Header Key"]);
    let nonce = kdf(&response_iv, &[b"AEAD Resp Header IV"]);
    Aead::new(Cipher::Aes128Gcm, &key)
        .seal(&nonce12(&nonce), &[], &mut sealed)
        .expect("seal response header");
    length.extend_from_slice(&sealed);
    length
}

/// Response-direction record codec with the keys derived from the request.
fn response_records(cipher: Cipher) -> Records {
    let response_key = sha256_16(&REQUEST_KEY);
    let response_iv = sha256_16(&REQUEST_IV);
    Records::new(
        cipher,
        &response_key,
        &response_iv,
        &REQUEST_KEY,
        &REQUEST_IV,
    )
}

/// A complete valid response: header, the payload records and a termination.
fn valid_stream(cipher: Cipher, payloads: &[&[u8]]) -> Vec<u8> {
    let mut out = seal_response_header(&[MARKER, 0, 0, 0]);
    let mut records = response_records(cipher);
    let mut sealed = BytesMut::new();
    for payload in payloads {
        records.seal(payload, &mut sealed).expect("seal record");
    }
    records
        .seal(&[], &mut sealed)
        .expect("seal termination record");
    out.extend_from_slice(&sealed);
    out
}

/// A valid header followed by an authenticated length of `u16::MAX` and only a
/// fragment of the announced payload: the parser must stop at EOF within the
/// `u16` bound instead of allocating from an unauthenticated number.
fn max_length_stream() -> Vec<u8> {
    let mut out = seal_response_header(&[MARKER, 0, 0, 0]);
    let mut records = response_records(Cipher::Aes128Gcm);
    // `open_length` adds the 16-byte tag back to the sealed value.
    let mut length = (u16::MAX - 16).to_be_bytes().to_vec();
    records.length.seal(&mut length).expect("seal length");
    out.extend_from_slice(&length);
    out.extend_from_slice(&[0u8; 64]);
    out
}

/// Valid prefixes and edge cases to mutate: empty, garbage, a real response,
/// a marker mismatch, and the maximum authenticated length.
fn seed_corpus(cipher: Cipher) -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        vec![0xab; 18],
        seal_response_header(&[MARKER, 0, 0, 0]),
        seal_response_header(&[MARKER ^ 0xff, 0, 0, 0]),
        valid_stream(cipher, &[b"hello", b"world"]),
        valid_stream(cipher, &[]),
        max_length_stream(),
    ]
}

/// Byte fragments spliced into the seeds: authenticated-length shapes, AEAD
/// tag shapes and padding.
const TOKENS: &[&[u8]] = &[
    &[0xff; 18],
    &[0x00; 18],
    &[0xff, 0xff],
    &[0x00, 0x00],
    &[0xab; 16],
    &[0x00; 16],
];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(8) {
            0 => flip_bit(rng, &mut bytes),
            1 => truncate(rng, &mut bytes),
            2 => remove_range(rng, &mut bytes),
            3 => duplicate_range(rng, &mut bytes),
            4 => insert_token(rng, &mut bytes),
            5 => replace_range(rng, &mut bytes),
            6 => append_bytes(rng, &mut bytes),
            _ => splice_seed(rng, &mut bytes, seed),
        }
    }
    bytes
}

fn flip_bit(rng: &mut Rng, bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    let index = rng.below(bytes.len());
    bytes[index] ^= 1 << rng.below(8);
}

fn truncate(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.len() > 1 {
        let len = rng.below(bytes.len());
        bytes.truncate(len);
    }
}

fn remove_range(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(16));
    bytes.drain(start..start + len);
}

fn duplicate_range(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(32));
    let chunk = bytes[start..start + len].to_vec();
    let at = rng.below(bytes.len() + 1);
    bytes.splice(at..at, chunk);
}

fn insert_token(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let token = TOKENS[rng.below(TOKENS.len())];
    let at = rng.below(bytes.len() + 1);
    bytes.splice(at..at, token.iter().copied());
}

fn replace_range(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let token = TOKENS[rng.below(TOKENS.len())];
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(8));
    bytes.splice(start..start + len, token.iter().copied());
}

fn append_bytes(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let len = rng.below(64);
    for _ in 0..len {
        let byte = rng.byte();
        bytes.push(byte);
    }
}

fn splice_seed(rng: &mut Rng, bytes: &mut Vec<u8>, seed: &[u8]) {
    if bytes.is_empty() || seed.is_empty() {
        return;
    }
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(64));
    let from = rng.below(seed.len());
    let take = (seed.len() - from).min(len);
    bytes.splice(start..start + len, seed[from..from + take].iter().copied());
}

/// Reusable parser instance. `VmessStream::new` runs two full KDF chains and
/// dominates the fuzz budget (about 34 s of 43 s per 100k runs in a debug
/// build), so the expensive key schedule is built once per cipher and only the
/// mutable state is reset. [`assert_reset_matches_fresh`] proves the reset is
/// equivalent to a fresh instance before the loop relies on it.
struct Harness {
    stream: VmessStream<FuzzReader>,
}

impl Harness {
    fn new(cipher: Cipher) -> Self {
        let reader = FuzzReader {
            data: Vec::new(),
            pos: 0,
            chunk: 1,
            served: 0,
        };
        Self {
            stream: VmessStream::new(reader, cipher, &REQUEST_KEY, &REQUEST_IV, MARKER),
        }
    }

    /// Returns the stream to its post-construction state and loads `data`.
    fn reset(&mut self, data: &[u8], chunk: usize) {
        let stream = &mut self.stream;
        stream.inner = FuzzReader {
            data: data.to_vec(),
            pos: 0,
            chunk,
            served: 0,
        };
        stream.pending = BytesMut::new();
        stream.pending_pos = 0;
        stream.read_raw = BytesMut::new();
        stream.read_plain = BytesMut::new();
        stream.read_pos = 0;
        stream.state = ReadState::ResponseHeaderLength;
        stream.failed = false;
        stream.response.body.next = Some(0);
        stream.response.length.next = Some(0);
        let mut shake = Shake128::default();
        shake.update(&sha256_16(&REQUEST_IV));
        stream.response.mask = shake.finalize_xof();
    }
}

/// Drives the response parser over `data`, served in the reader's chunk size.
///
/// Polls the future by hand with a no-op waker: the reader is always ready, so
/// a `Pending` would be a bug, and the step budget turns a would-be loop into a
/// failure instead of a hang.
fn drive(stream: &mut VmessStream<FuzzReader>, data: &[u8]) -> Outcome {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut out = [0u8; 256];
    let mut outcome = Outcome::default();
    let budget = data.len() + 8;
    loop {
        outcome.steps += 1;
        outcome.raw = outcome.raw.max(stream.read_raw.len());
        outcome.plain = outcome.plain.max(stream.read_plain.len());
        outcome.capacity = outcome
            .capacity
            .max(stream.read_raw.capacity() + stream.read_plain.capacity());
        let mut buf = ReadBuf::new(&mut out);
        match stream.poll_read_inner(&mut cx, &mut buf) {
            Poll::Pending => panic!("in-memory reader returned Pending"),
            Poll::Ready(Ok(())) => {
                let filled = buf.filled().len();
                if filled == 0 {
                    break;
                }
                outcome.bytes += filled;
            }
            Poll::Ready(Err(error)) => {
                outcome.error = Some(error.kind());
                break;
            }
        }
        assert!(
            outcome.steps <= budget,
            "parser made no bounded progress on {data:02x?}"
        );
    }
    assert!(
        outcome.raw <= MAX_BUFFER && outcome.plain <= MAX_BUFFER && outcome.capacity <= MAX_BUFFER,
        "parser buffer grew past {MAX_BUFFER} on {data:02x?}: {outcome:?}"
    );
    assert_eq!(
        stream.inner.served, stream.inner.pos,
        "reader served bytes it did not consume"
    );
    outcome.served = stream.inner.served;
    outcome
}

fn check(harness: &mut Harness, data: &[u8], chunk: usize, iteration: usize) -> Outcome {
    harness.reset(data, chunk);
    match catch_unwind(AssertUnwindSafe(|| drive(&mut harness.stream, data))) {
        Ok(outcome) => outcome,
        Err(_) => panic!("VMess header parser panicked at iteration {iteration} on {data:02x?}"),
    }
}

/// The reset harness must be indistinguishable from a fresh `VmessStream`:
/// otherwise the loop would silently stop exercising the real initial state.
fn assert_reset_matches_fresh() {
    for cipher in [Cipher::Aes128Gcm, Cipher::ChaCha20Poly1305] {
        let mut harness = Harness::new(cipher);
        for seed in seed_corpus(cipher) {
            for chunk in [1, 7, 8192] {
                let fresh = {
                    let reader = FuzzReader {
                        data: seed.clone(),
                        pos: 0,
                        chunk,
                        served: 0,
                    };
                    let mut stream =
                        VmessStream::new(reader, cipher, &REQUEST_KEY, &REQUEST_IV, MARKER);
                    drive(&mut stream, &seed)
                };
                harness.reset(&seed, chunk);
                let reused = drive(&mut harness.stream, &seed);
                assert_eq!(
                    (
                        fresh.error,
                        fresh.bytes,
                        fresh.steps,
                        fresh.raw,
                        fresh.plain,
                        fresh.capacity,
                        fresh.served
                    ),
                    (
                        reused.error,
                        reused.bytes,
                        reused.steps,
                        reused.raw,
                        reused.plain,
                        reused.capacity,
                        reused.served
                    ),
                    "reset harness diverged from a fresh stream (chunk {chunk})"
                );
            }
        }
    }
}

#[test]
fn fuzz_vmess_header_parser_survives_mutations() {
    assert_reset_matches_fresh();
    let started = Instant::now();
    let mut rng = Rng::new(SEED);
    let corpus = [
        seed_corpus(Cipher::Aes128Gcm),
        seed_corpus(Cipher::ChaCha20Poly1305),
    ];
    let mut harnesses = [
        Harness::new(Cipher::Aes128Gcm),
        Harness::new(Cipher::ChaCha20Poly1305),
    ];
    let (mut errors, mut plaintext, mut eofs, mut random_inputs) = (0usize, 0usize, 0usize, 0usize);

    for iteration in 0..ITERATIONS {
        let chacha = rng.below(2) == 0;
        let chunk = [1, 2, 3, 7, 16, 64, 8192][rng.below(7)];
        let harness = &mut harnesses[usize::from(chacha)];

        if rng.below(4) == 0 {
            // Pure random input: the AEAD must reject it, never yield plaintext.
            random_inputs += 1;
            let len = rng.below(300);
            let data: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            let outcome = check(harness, &data, chunk, iteration);
            assert_eq!(
                outcome.bytes, 0,
                "forged input produced plaintext at iteration {iteration}: {data:02x?}"
            );
            assert!(
                matches!(
                    outcome.error,
                    None | Some(io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof)
                ),
                "unexpected error kind at iteration {iteration}: {outcome:?}"
            );
        } else {
            let seeds = &corpus[usize::from(chacha)];
            let seed = &seeds[rng.below(seeds.len())];
            let data = mutate(&mut rng, seed);
            let outcome = check(harness, &data, chunk, iteration);
            match outcome.error {
                Some(kind) => {
                    assert!(
                        matches!(
                            kind,
                            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                        ),
                        "unexpected error kind at iteration {iteration}: {outcome:?}"
                    );
                    errors += 1;
                }
                None if outcome.bytes == 0 => eofs += 1,
                None => plaintext += 1,
            }
        }
    }

    let elapsed = started.elapsed();
    let per_second = ITERATIONS as f64 / elapsed.as_secs_f64();
    eprintln!(
        "fuzz_vmess: {ITERATIONS} iterations in {elapsed:.2?} ({per_second:.0} iters/sec), \
         random {random_inputs}, errors {errors}, plaintext {plaintext}, eof {eofs}"
    );
    // Not vacuous: the valid seeds reach the record layer, and forged input is
    // rejected rather than silently accepted.
    assert!(
        plaintext > 0,
        "no mutated response reached the record layer"
    );
    assert!(errors > 0, "no mutated response was rejected");
    // A hang guard, not a performance gate: the corpus is seeded, so the work
    // is identical on every run, while the wall clock also measures the load
    // of the shared host (the same run took 30.4 s next to seven parallel test
    // binaries, T589). A real regression - a stuck parser - blows far past
    // this ceiling; ordinary scheduler noise does not.
    assert!(
        elapsed < Duration::from_secs(300),
        "fuzz run took {elapsed:.2?}; the parser may be stuck"
    );
}
