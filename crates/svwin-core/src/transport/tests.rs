//! Shared mock servers and frame helpers for the transport tests.
//!
//! Everything here runs on localhost and speaks the server side of the
//! protocols, so the client code is exercised against the wire format rather
//! than against itself.

use std::io;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use super::grpc::{decode_hunk, encode_hunk};
use super::{HttpHead, MAX_HTTP_HEAD, read_http_head};

// --- Local Xray interop ------------------------------------------------------

/// UUID of the throwaway VLESS users of the interop labs.
pub(crate) const INTEROP_UUID: &str = "f0e1d2c3-b4a5-4968-8776-051423324150";

/// Serializes Xray labs across test modules: two labs probing for a free port
/// at the same time could pick the same one. Held for the life of the lab.
static XRAY_LAB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The Xray binary; `SVWIN_XRAY_BIN` overrides the local install.
pub(crate) fn xray_binary() -> Option<std::path::PathBuf> {
    if let Some(path) = std::env::var_os("SVWIN_XRAY_BIN") {
        return Some(std::path::PathBuf::from(path));
    }
    let path = std::path::PathBuf::from("/opt/happ/bin/core/xray");
    path.is_file().then_some(path)
}

fn free_tcp_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

async fn wait_tcp(addr: std::net::SocketAddr) -> bool {
    // 30 s, not 5 s: a loaded machine can delay a Go process's startup for
    // seconds and the bound only guards against a hang (T371).
    for _ in 0..600 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// TCP echo backend: every byte read is written back.
pub(crate) async fn spawn_tcp_echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// A running Xray VLESS inbound (plaintext) with a freedom outbound and an
/// echo backend, for the ignored interop tests.
///
/// `stream_settings` is the inbound's `streamSettings` JSON, so a test picks
/// the transport (ws, grpc, httpupgrade, xhttp, ...) exactly like a server
/// config would.
pub(crate) struct XrayLab {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) echo: std::net::SocketAddr,
    dir: std::path::PathBuf,
    child: std::process::Child,
    /// Kept until the lab drops: see [`XRAY_LAB_LOCK`].
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

impl XrayLab {
    /// Starts Xray on an ephemeral port; `None` when the binary is missing.
    pub(crate) async fn start(stream_settings: serde_json::Value) -> Option<Self> {
        use std::process::{Command, Stdio};
        let lock = XRAY_LAB_LOCK.lock().await;
        let xray = xray_binary()?;
        let dir = std::env::temp_dir().join(format!(
            "svwin-transport-lab-{}-{}",
            std::process::id(),
            free_tcp_port()
        ));
        std::fs::create_dir_all(&dir).expect("lab directory");
        let echo = spawn_tcp_echo().await;
        let port = free_tcp_port();
        let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        let config = serde_json::json!({
            "log": {
                "loglevel": "debug",
                "error": dir.join("server.log"),
                "access": dir.join("access.log"),
            },
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": INTEROP_UUID}],
                    "decryption": "none",
                },
                "streamSettings": stream_settings,
            }],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["geoip:private"]}]},
            }],
        });
        std::fs::write(
            dir.join("server.json"),
            serde_json::to_vec_pretty(&config).expect("server json"),
        )
        .expect("write server config");
        let child = Command::new(&xray)
            .arg("run")
            .arg("-c")
            .arg(dir.join("server.json"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn xray");
        let lab = Self {
            addr,
            echo,
            dir,
            child,
            _lock: lock,
        };
        assert!(
            wait_tcp(addr).await,
            "Xray inbound did not start:\n{}",
            lab.log()
        );
        Some(lab)
    }

    /// Xray's own log, for a failing assertion.
    pub(crate) fn log(&self) -> String {
        let error = std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default();
        let access = std::fs::read_to_string(self.dir.join("access.log")).unwrap_or_default();
        format!("{error}\n--- access ---\n{access}")
    }
}

impl Drop for XrayLab {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// One VLESS echo round trip through `outbound` to the lab's echo backend:
/// writes `payload`, reads exactly as many bytes back.
pub(crate) async fn vless_echo(
    outbound: &crate::outbound::vless::VlessOutbound,
    lab: &XrayLab,
    payload: &[u8],
) -> Vec<u8> {
    use svwin_proto::vless::VlessAddress;

    use crate::outbound::Target;

    let endpoint = svwin_proto::config::Endpoint {
        host: "127.0.0.1".to_string(),
        port: lab.addr.port(),
    };
    let target = Target {
        address: VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        port: lab.echo.port(),
    };
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        outbound.connect_to(&endpoint, target),
    )
    .await
    .unwrap_or_else(|_| panic!("VLESS connect timed out\n{}", lab.log()))
    .unwrap_or_else(|error| panic!("VLESS connect failed: {error}\n{}", lab.log()));
    stream.write_all(payload).await.expect("write payload");
    let mut reply = vec![0u8; payload.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_exact(&mut reply),
    )
    .await
    .unwrap_or_else(|_| panic!("echo read timed out\n{}", lab.log()))
    .unwrap_or_else(|error| panic!("echo read failed: {error}\n{}", lab.log()));
    reply
}

/// Reads one HTTP request head from an accepted connection.
pub(crate) async fn read_request_head<S>(stream: &mut S) -> io::Result<HttpHead>
where
    S: AsyncRead + Unpin,
{
    let (head, _leftover) = read_http_head(stream, MAX_HTTP_HEAD).await?;
    Ok(head)
}

/// `Sec-WebSocket-Accept` value for a request key.
pub(crate) fn ws_accept_key(key: &str) -> String {
    use base64::Engine as _;
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Accepts one TCP connection and completes a server-side WebSocket upgrade.
pub(crate) async fn accept_ws(listener: &TcpListener) -> io::Result<tokio::net::TcpStream> {
    let (tcp, _) = listener.accept().await?;
    ws_server_handshake(tcp).await
}

/// Completes a server-side WebSocket upgrade over `stream`.
pub(crate) async fn ws_server_handshake<S>(mut stream: S) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = read_request_head(&mut stream).await?;
    assert_eq!(
        head.method.as_deref(),
        Some("GET"),
        "expected a GET request"
    );
    let key = head.header("sec-websocket-key").unwrap_or_default();
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\
         \r\n",
        ws_accept_key(key)
    );
    stream.write_all(response.as_bytes()).await?;
    Ok(stream)
}

/// Reads one masked client frame and returns its unmasked opcode and payload.
pub(crate) async fn ws_read<S>(stream: &mut S) -> io::Result<(u8, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let length = match header[1] & 0x7f {
        126 => usize::from(u16::from_be_bytes(read_exact(stream).await?)),
        127 => {
            let raw: [u8; 8] = read_exact(stream).await?;
            usize::try_from(u64::from_be_bytes(raw))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?
        }
        short => usize::from(short),
    };
    if !masked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client frame is not masked",
        ));
    }
    let mask: [u8; 4] = read_exact(stream).await?;
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await?;
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    Ok((opcode, payload))
}

async fn read_exact<S, const N: usize>(stream: &mut S) -> io::Result<[u8; N]>
where
    S: AsyncRead + Unpin,
{
    let mut bytes = [0u8; N];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

/// Writes one unmasked server frame.
pub(crate) async fn ws_write<S>(stream: &mut S, opcode: u8, payload: &[u8]) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x80 | opcode);
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= usize::from(u16::MAX) {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await
}

/// Accepts one TCP connection and completes a server-side HTTPUpgrade.
///
/// Returns the stream and the request head the client sent.
pub(crate) async fn accept_httpupgrade(
    listener: &TcpListener,
) -> io::Result<(tokio::net::TcpStream, HttpHead)> {
    let (tcp, _) = listener.accept().await?;
    httpupgrade_server_handshake(tcp).await
}

/// Completes a server-side HTTPUpgrade over `stream`.
pub(crate) async fn httpupgrade_server_handshake<S>(mut stream: S) -> io::Result<(S, HttpHead)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (head, _leftover) = read_http_head(&mut stream, MAX_HTTP_HEAD).await?;
    let response =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    stream.write_all(response).await?;
    Ok((stream, head))
}

/// Server side of one bidirectional gRPC call over h2.
pub(crate) struct GrpcServerIo {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    buffer: BytesMut,
}

impl GrpcServerIo {
    /// Reads the next gRPC message, if any.
    pub(crate) async fn read_message(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if self.buffer.len() >= 5 {
                let length = u32::from_be_bytes([
                    self.buffer[1],
                    self.buffer[2],
                    self.buffer[3],
                    self.buffer[4],
                ]) as usize;
                if self.buffer.len() >= 5 + length {
                    self.buffer.advance(5);
                    let message = self.buffer.split_to(length);
                    return decode_hunk(&message).map(Some);
                }
            }
            match self.recv.data().await {
                Some(Ok(data)) => {
                    self.recv
                        .flow_control()
                        .release_capacity(data.len())
                        .map_err(io::Error::other)?;
                    self.buffer.extend_from_slice(&data);
                }
                Some(Err(error)) => return Err(io::Error::other(error)),
                None => return Ok(None),
            }
        }
    }

    /// Writes one gRPC message carrying `payload` as a `Hunk`.
    pub(crate) async fn write_message(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut hunk = Vec::with_capacity(1 + payload.len());
        encode_hunk(payload, &mut hunk);
        let mut message = Vec::with_capacity(5 + hunk.len());
        message.push(0);
        message.extend_from_slice(&(hunk.len() as u32).to_be_bytes());
        message.extend_from_slice(&hunk);
        self.write_raw(&message).await
    }

    /// Writes raw DATA bytes on the gRPC stream.
    pub(crate) async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send.reserve_capacity(bytes.len());
        while self.send.capacity() == 0 {
            match std::future::poll_fn(|cx| self.send.poll_capacity(cx)).await {
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(io::Error::other(error)),
                None => return Err(io::Error::new(io::ErrorKind::BrokenPipe, "gRPC closed")),
            }
        }
        self.send
            .send_data(Bytes::copy_from_slice(bytes), false)
            .map_err(io::Error::other)
    }

    /// Ends the call with `trailers`.
    pub(crate) fn send_trailers(&mut self, trailers: http::HeaderMap) -> io::Result<()> {
        self.send.send_trailers(trailers).map_err(io::Error::other)
    }

    /// Ends the call with `grpc-status: <status>` trailers.
    pub(crate) async fn finish(mut self, status: u32) -> io::Result<()> {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from(status));
        self.send_trailers(trailers)
    }
}

/// Accepts one h2 connection and one gRPC request, answers `200`.
///
/// Returns the call I/O, the request path and the `content-type` header.
pub(crate) async fn accept_grpc(
    listener: &TcpListener,
) -> io::Result<(GrpcServerIo, String, Option<String>)> {
    let (tcp, _) = listener.accept().await?;
    grpc_server_handshake(tcp).await
}

/// Like [`accept_grpc`], but answers with extra headers and optionally ends
/// the stream right away (a trailers-only gRPC response).
pub(crate) async fn accept_grpc_with(
    listener: &TcpListener,
    headers: &[(&str, &str)],
    end_stream: bool,
) -> io::Result<(GrpcServerIo, String, Option<String>)> {
    let (tcp, _) = listener.accept().await?;
    grpc_server_handshake_with(tcp, headers, end_stream).await
}

/// Completes an h2 server handshake and accepts one gRPC request.
pub(crate) async fn grpc_server_handshake<S>(
    stream: S,
) -> io::Result<(GrpcServerIo, String, Option<String>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    grpc_server_handshake_with(stream, &[], false).await
}

async fn grpc_server_handshake_with<S>(
    stream: S,
    headers: &[(&str, &str)],
    end_stream: bool,
) -> io::Result<(GrpcServerIo, String, Option<String>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut connection = h2::server::handshake(stream)
        .await
        .map_err(io::Error::other)?;
    let (request, mut respond) = connection
        .accept()
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no h2 request"))?
        .map_err(io::Error::other)?;
    tokio::spawn(async move {
        while let Some(result) = connection.accept().await {
            if result.is_err() {
                return;
            }
        }
    });
    let path = request.uri().path().to_string();
    let content_type = request
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(ToString::to_string);
    let mut response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc");
    for (name, value) in headers {
        response = response.header(*name, *value);
    }
    let response = response.body(()).map_err(io::Error::other)?;
    let send = respond
        .send_response(response, end_stream)
        .map_err(io::Error::other)?;
    Ok((
        GrpcServerIo {
            send,
            recv: request.into_body(),
            buffer: BytesMut::new(),
        },
        path,
        content_type,
    ))
}
