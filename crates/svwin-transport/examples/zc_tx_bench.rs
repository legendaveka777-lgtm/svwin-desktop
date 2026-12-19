//! Zero-copy TX measurement harness for `svwin_transport::zc_tx` (T294).
//!
//! Runs a real TLS session over loopback TCP - a `RealityStream` client in this
//! process and a plain shaped-rustls server in a child process, so the server's
//! CPU is not charged to the sender - and compares the ordinary copy path
//! (`--zc off`) with the `MSG_ZEROCOPY` adapter (`--zc on`).
//!
//! Per run it reports MiB/s, CPU time per MiB and per write, the p50/p99 of one
//! `write_all` and the adapter counters (`zc_sends`, completions marked copied,
//! fallbacks, abandoned buffers). Hardware cache counters come from wrapping
//! the whole invocation in `perf stat -e cache-misses,cache-references,...`.
//!
//! Run:
//! `cargo run --release -p svwin-transport --example zc_tx_bench -- [flags]`
//!
//! Flags: `--zc on|off` (default on), `--mib N` per run (default 256),
//! `--runs N` (default 5), `--write BYTES` per `write_all` (default 16384 -
//! one TLS record; 1400 approximates one game packet).

use std::io::{BufRead, BufReader, Write as _};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

use shaped_rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use shaped_rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use shaped_rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection,
    SignatureScheme, crypto::CryptoProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use svwin_transport::reality::RealityStream;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Zc {
    On,
    Off,
}

struct Args {
    server: bool,
    bind: Option<String>,
    connect: Option<String>,
    port: u16,
    zc: Zc,
    mib: usize,
    runs: usize,
    write: usize,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            server: false,
            bind: None,
            connect: None,
            port: 0,
            zc: Zc::On,
            mib: 256,
            runs: 5,
            write: 16 * 1024,
        }
    }
}

fn parse_args() -> Args {
    let mut args = Args::default();
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "--server" => args.server = true,
            "--bind" => {
                i += 1;
                args.bind = Some(raw.get(i).expect("--bind value").clone());
            }
            "--connect" => {
                i += 1;
                args.connect = Some(raw.get(i).expect("--connect value").clone());
            }
            "--port" => {
                i += 1;
                args.port = raw.get(i).expect("--port value").parse().expect("--port");
            }
            "--zc" => {
                i += 1;
                args.zc = match raw.get(i).map(String::as_str) {
                    Some("on") => Zc::On,
                    Some("off") => Zc::Off,
                    other => panic!("--zc expects on|off, got {other:?}"),
                };
            }
            "--mib" => {
                i += 1;
                args.mib = raw.get(i).expect("--mib value").parse().expect("--mib");
            }
            "--runs" => {
                i += 1;
                args.runs = raw.get(i).expect("--runs value").parse().expect("--runs");
            }
            "--write" => {
                i += 1;
                args.write = raw.get(i).expect("--write value").parse().expect("--write");
            }
            other => panic!("unknown flag {other}"),
        }
        i += 1;
    }
    args
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider())
}

/// Fixed localhost test certificate and key (test-only credentials, the same
/// pair the transport tests use): the server child process and the client
/// must agree on one certificate.
const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBcjCCARigAwIBAgIUe4NmUALri2qf+9ysOFmBT/ILB9IwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMTExMTY0N1oXDTM2MTIwODEx
MTY0N1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAErcSGsa//fOLEu6eL2KZnZg0GBLC44D53434jhJosqfOw6PS39uBYn24Y
v9lTRrN9hDkU0d6g7iGykCb2Gecyc6NIMEYwHQYDVR0OBBYEFHEFpszj/USI8PlQ
nThkBMHmy2D0MA8GA1UdEwEB/wQFMAMBAf8wFAYDVR0RBA0wC4IJbG9jYWxob3N0
MAoGCCqGSM49BAMCA0gAMEUCIG3LGv3IaAZjhI1WrmJxBSVQvYVZm8YI2bx3wVR0
bwzbAiEAgEXxj7LvXl4ae2L1qay+KbGHWeWjN7Lznc02y/RIEaw=
-----END CERTIFICATE-----";

const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcoIw+AvpoAoLq088
k8O/bIhJHPwc66RDXS56+kHllMmhRANCAAStxIaxr/984sS7p4vYpmdmDQYEsLjg
PnfjfiOEmiyp87Do9Lf24Fifbhi/2VNGs32EORTR3qDuIbKQJvYZ5zJz
-----END PRIVATE KEY-----";

/// Self-signed localhost certificate and its key.
fn test_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    use shaped_rustls::pki_types::pem::PemObject;
    (
        CertificateDer::from_pem_slice(TEST_CERT.as_bytes()).expect("certificate PEM"),
        PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).expect("private key PEM"),
    )
}

fn server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> ServerConfig {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&shaped_rustls::version::TLS13])
        .expect("server versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server cert");
    config.send_tls13_tickets = 0;
    config
}

fn client_config() -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&shaped_rustls::version::TLS13])
        .expect("client versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny {
            provider: provider(),
        }))
        .with_no_client_auth();
    config.resumption = shaped_rustls::client::Resumption::disabled();
    config
}

/// Accepts the bench's self-signed certificate (it is a test stand).
#[derive(Debug)]
struct AcceptAny {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, shaped_rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, shaped_rustls::Error> {
        shaped_rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, shaped_rustls::Error> {
        shaped_rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Child-process TLS sink: accepts one connection, counts plaintext bytes,
/// exits on EOF. Prints `PORT=<n>` once listening.
async fn serve(args: &Args) -> std::io::Result<()> {
    let (cert, key) = test_cert();
    let config = Arc::new(server_config(cert, key));
    let host = args.bind.as_deref().unwrap_or("127.0.0.1");
    let listener = TcpListener::bind((host, args.port)).await?;
    println!("PORT={}", listener.local_addr()?.port());
    std::io::stdout().flush()?;
    let (io, _) = listener.accept().await?;
    io.set_nodelay(true)?;
    let mut conn = ServerConnection::new(config).map_err(std::io::Error::other)?;
    let (mut reader, mut writer) = io.into_split();
    let mut pending = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        while conn.wants_write() {
            let mut out = Vec::new();
            if conn.write_tls(&mut out).is_err() {
                return Ok(());
            }
            if writer.write_all(&out).await.is_err() {
                return Ok(());
            }
        }
        loop {
            match std::io::Read::read(&mut conn.reader(), &mut buf) {
                Ok(0) => break,
                Ok(n) => total += n as u64,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => return Ok(()),
            }
        }
        if !conn.wants_read() {
            eprintln!("BYTES={total}");
            return Ok(());
        }
        if pending.is_empty() {
            match reader.read(&mut buf).await {
                Ok(0) => {
                    eprintln!("BYTES={total}");
                    return Ok(());
                }
                Ok(n) => pending.extend_from_slice(&buf[..n]),
                Err(_) => return Ok(()),
            }
        }
        match conn.read_tls(&mut &pending[..]) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(consumed) => {
                pending.drain(..consumed);
                if conn.process_new_packets().is_err() {
                    return Ok(());
                }
            }
        }
    }
}

/// User + system CPU of this process.
fn cpu_time() -> std::time::Duration {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: RUSAGE_SELF fills a rusage we own.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let us = |t: libc::timeval| {
        std::time::Duration::from_secs(t.tv_sec as u64)
            + std::time::Duration::from_micros(t.tv_usec as u64)
    };
    us(usage.ru_utime) + us(usage.ru_stime)
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    if n == 0 {
        return 0.0;
    }
    values[n / 2]
}

fn percentile(sorted: &[u32], p: f64) -> u32 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

struct Run {
    mib_s: f64,
    cpu_us_per_mib: f64,
    cpu_us_per_write: f64,
    p50: u32,
    p99: u32,
    zc: Option<svwin_transport::zc_tx::ZcStats>,
}

fn spawn_server(args: &Args) -> std::io::Result<(Child, u16)> {
    // `ZC_BENCH_SERVER_PREFIX` runs the sink through a wrapper, e.g.
    // `sudo ip netns exec <ns>` so the peer sits behind a real veth device
    // instead of loopback (loopback marks zerocopy sends as copied).
    let mut cmd = match std::env::var("ZC_BENCH_SERVER_PREFIX") {
        Ok(prefix) if !prefix.trim().is_empty() => {
            let mut words = prefix.split_whitespace();
            let mut cmd = Command::new(words.next().expect("prefix program"));
            cmd.args(words);
            cmd.arg(std::env::current_exe()?);
            cmd
        }
        _ => Command::new(std::env::current_exe()?),
    };
    cmd.arg("--server");
    if let Some(bind) = &args.bind {
        cmd.args(["--bind", bind]);
    }
    if args.port != 0 {
        cmd.args(["--port", &args.port.to_string()]);
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let stdout = child.stdout.take().expect("child stdout");
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line)?;
    let port = line
        .trim()
        .strip_prefix("PORT=")
        .expect("child reports its port")
        .parse()
        .expect("port number");
    Ok((child, port))
}

async fn one_run(args: &Args, client_config: &ClientConfig) -> std::io::Result<Run> {
    // With --connect the server already runs elsewhere (e.g. a veth peer in
    // another network namespace); otherwise a child process is spawned here.
    let mut child = None;
    let port = match &args.connect {
        Some(_) => args.port,
        None => {
            let (spawned, port) = spawn_server(args)?;
            child = Some(spawned);
            port
        }
    };
    let host = args.connect.as_deref().unwrap_or("127.0.0.1");
    let tcp = TcpStream::connect((host, port)).await?;
    tcp.set_nodelay(true)?;
    let conn = ClientConnection::new(
        Arc::new(client_config.clone()),
        ServerName::try_from("localhost").expect("server name"),
    )
    .map_err(std::io::Error::other)?;
    let mut stream = RealityStream::new(tcp, conn);
    if args.zc == Zc::On {
        // The adapter is opt-in since T410; this microbench is the explicit
        // opt-in it exists for.
        stream = stream.with_zc_tx_forced();
    }
    stream
        .handshake()
        .await
        .map_err(|err| std::io::Error::other(err.to_string()))?;

    let payload = vec![0x5Au8; args.write];
    let total = args.mib * 1024 * 1024;
    let mut latencies = Vec::with_capacity(total / args.write);
    let cpu0 = cpu_time();
    let start = Instant::now();
    let mut written = 0;
    while written < total {
        let t = Instant::now();
        stream.write_all(&payload).await?;
        latencies.push(t.elapsed().as_micros() as u32);
        written += payload.len();
    }
    stream.flush().await?;
    let elapsed = start.elapsed();
    let cpu = cpu_time() - cpu0;

    latencies.sort_unstable();
    let run = Run {
        mib_s: args.mib as f64 / elapsed.as_secs_f64(),
        cpu_us_per_mib: cpu.as_micros() as f64 / args.mib as f64,
        cpu_us_per_write: cpu.as_micros() as f64 / latencies.len() as f64,
        p50: percentile(&latencies, 0.50),
        p99: percentile(&latencies, 0.99),
        zc: stream.zc_tx_stats(),
    };
    // close_notify, then the socket; the server exits on EOF.
    let _ = stream.shutdown().await;
    drop(stream);
    if let Some(mut child) = child {
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok(run)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args = parse_args();
    if args.server {
        return serve(&args).await;
    }
    let client_config = client_config();
    println!(
        "zc={} write={} mib={} runs={}",
        if args.zc == Zc::On { "on" } else { "off" },
        args.write,
        args.mib,
        args.runs
    );
    let mut runs = Vec::new();
    for i in 0..args.runs {
        let run = one_run(&args, &client_config).await?;
        println!(
            "run {}: {:8.1} MiB/s  cpu {:7.2} µs/MiB {:6.2} µs/write  p50 {:5} µs p99 {:5} µs  zc {}",
            i + 1,
            run.mib_s,
            run.cpu_us_per_mib,
            run.cpu_us_per_write,
            run.p50,
            run.p99,
            run.zc.map_or_else(
                || "-".to_string(),
                |s| format!(
                    "sends={} copied={} fallbacks={} abandoned={}",
                    s.zc_sends, s.copied_completions, s.fallbacks, s.abandoned
                )
            ),
        );
        runs.push(run);
    }
    let mut mib_s: Vec<f64> = runs.iter().map(|r| r.mib_s).collect();
    let mut cpu_mib: Vec<f64> = runs.iter().map(|r| r.cpu_us_per_mib).collect();
    let mut cpu_write: Vec<f64> = runs.iter().map(|r| r.cpu_us_per_write).collect();
    let mut p50: Vec<u32> = runs.iter().map(|r| r.p50).collect();
    let mut p99: Vec<u32> = runs.iter().map(|r| r.p99).collect();
    p50.sort_unstable();
    p99.sort_unstable();
    println!(
        "median: {:.1} MiB/s  cpu {:.2} µs/MiB {:.2} µs/write  p50 {} µs p99 {} µs",
        median(&mut mib_s),
        median(&mut cpu_mib),
        median(&mut cpu_write),
        percentile(&p50, 0.5),
        percentile(&p99, 0.5),
    );
    Ok(())
}
