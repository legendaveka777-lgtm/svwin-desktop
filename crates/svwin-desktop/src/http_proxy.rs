//! Loopback HTTP proxy used for the subscription download.
//!
//! `reqwest` has no hook for `SO_MARK`, so a subscription fetched while the
//! system tunnel is active would enter the tunnel. Instead the download is
//! pointed at this proxy, which dials the subscription server through the
//! marked direct outbound - the same mark every other daemon socket carries.
//!
//! Both proxy forms are supported: `CONNECT host:port` (https) and an
//! absolute-form request line (`GET http://host/path`, plain http).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use svwin_core::outbound::{BoxedStream, Outbound, Target};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Longest accepted request head.
const MAX_HEAD: usize = 16 * 1024;

/// Deadline for one request head: a client that connects and stalls must not
/// hold a task forever.
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);

/// Backoff after a transient accept error.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Running proxy; it stops when the handle is dropped.
#[derive(Debug)]
pub struct ProxyHandle {
    /// Loopback address to hand to the HTTP client.
    pub addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
    }
}

/// Binds a loopback proxy that dials every target through `outbound`.
///
/// # Errors
///
/// I/O errors of the loopback listener.
pub async fn spawn(outbound: Arc<dyn Outbound>) -> io::Result<ProxyHandle> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let (shutdown, mut stop) = watch::channel(false);
    let task = tokio::spawn(async move {
        // Owned by this task: when the handle is dropped the set is dropped
        // with it, and a `JoinSet` aborts every relay still in flight instead
        // of leaving detached tasks (and their descriptors) behind.
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                accepted = listener.accept() => {
                    let client = match accepted {
                        Ok((client, _)) => client,
                        Err(error) if crate::socks5::accept_error_is_transient(&error) => {
                            log::warn!("subscription proxy accept: {error}");
                            tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                            continue;
                        }
                        Err(_) => break,
                    };
                    let outbound = Arc::clone(&outbound);
                    connections.spawn(async move {
                        let _ = handle(client, outbound).await;
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
        // The handle is gone: abort the relays and wait for them to end.
        connections.shutdown().await;
    });
    Ok(ProxyHandle {
        addr,
        shutdown,
        task,
    })
}

/// Serves one client: parses the head, dials the target, relays both ways.
async fn handle(mut client: TcpStream, outbound: Arc<dyn Outbound>) -> io::Result<()> {
    let head = match read_head(&mut client).await {
        Ok(Some(head)) => head,
        Ok(None) => return Ok(()),
        // An oversized head is the client's fault: say so instead of
        // dropping the connection silently.
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            return respond(&mut client, "400 Bad Request").await;
        }
        Err(error) => return Err(error),
    };
    let Some((line, headers, rest)) = split_head(&head) else {
        return respond(&mut client, "400 Bad Request").await;
    };
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or("HTTP/1.1");

    let (host, port, request) = if method.eq_ignore_ascii_case("CONNECT") {
        let Ok((host, port)) = split_authority(target) else {
            return respond(&mut client, "400 Bad Request").await;
        };
        (host, port, None)
    } else {
        let Ok(url) = url::Url::parse(target) else {
            return respond(&mut client, "400 Bad Request").await;
        };
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return respond(&mut client, "400 Bad Request").await;
        };
        // A non-special scheme keeps an empty path (`foo://host:80`); the
        // origin-form request line requires one, so it becomes "/".
        let mut path = if url.path().is_empty() {
            "/".to_owned()
        } else {
            url.path().to_owned()
        };
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        let mut rewritten = format!("{method} {path} {version}\r\n");
        for header in headers {
            // Proxy credentials are hop-by-hop: they are addressed to this
            // proxy and must never reach the origin server (RFC 9110 §7.6.1).
            // `Proxy-Connection` is the same, from the pre-standard era.
            if header.split_once(':').is_some_and(|(name, _)| {
                let name = name.trim();
                name.eq_ignore_ascii_case("proxy-connection")
                    || name.eq_ignore_ascii_case("proxy-authorization")
            }) {
                continue;
            }
            rewritten.push_str(header);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("\r\n");
        (host.to_owned(), port, Some(rewritten))
    };

    let mut upstream = match connect(&outbound, &host, port).await {
        Ok(stream) => stream,
        Err(error) => {
            log::debug!("subscription proxy: {host}:{port}: {error}");
            return respond(&mut client, "502 Bad Gateway").await;
        }
    };
    match request {
        None => {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?
        }
        Some(request) => upstream.write_all(request.as_bytes()).await?,
    }
    if !rest.is_empty() {
        upstream.write_all(rest).await?;
    }
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .map(|_| ())
}

/// Dials `host:port` through the marked outbound.
async fn connect(outbound: &Arc<dyn Outbound>, host: &str, port: u16) -> io::Result<BoxedStream> {
    let target = Target {
        address: host_address(host),
        port,
    };
    outbound
        .connect(target)
        .await
        .map_err(|error| io::Error::other(error.to_string()))
}

/// Address of a request host.
///
/// `Url::host_str` keeps the brackets of an IPv6 literal while a CONNECT
/// authority is split without them; both must become an IPv6 target instead
/// of a domain named `[::1]`. Everything that is not an IP literal stays a
/// domain, exactly as written.
fn host_address(host: &str) -> VlessAddress {
    let bare = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => VlessAddress::Ipv4(ip),
        Ok(IpAddr::V6(ip)) => VlessAddress::Ipv6(ip),
        Err(_) => VlessAddress::Domain(host.into()),
    }
}

/// Reads until the end of the request head; `None` on a closed connection.
async fn read_head(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    read_head_before(stream, tokio::time::Instant::now() + HEAD_TIMEOUT).await
}

/// [`read_head`] with an explicit deadline.
async fn read_head_before(
    stream: &mut TcpStream,
    deadline: tokio::time::Instant,
) -> io::Result<Option<Vec<u8>>> {
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if find_head_end(&head).is_some() {
            return Ok(Some(head));
        }
        if head.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head is too large",
            ));
        }
        let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request head timed out"))??;
        if read == 0 {
            return Ok(None);
        }
        head.extend_from_slice(&chunk[..read]);
    }
}

/// Splits a complete head into the request line, header lines and the bytes
/// after the blank line.
fn split_head(head: &[u8]) -> Option<(&str, Vec<&str>, &[u8])> {
    let end = find_head_end(head)?;
    let text = std::str::from_utf8(&head[..end]).ok()?;
    let rest = &head[end + 4..];
    let mut lines = text.split("\r\n");
    let line = lines.next()?;
    Some((line, lines.collect(), rest))
}

/// Offset of the `\r\n\r\n` terminator.
fn find_head_end(head: &[u8]) -> Option<usize> {
    head.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Splits `host:port`, accepting `[::1]:443`.
fn split_authority(authority: &str) -> io::Result<(String, u16)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid authority");
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) = rest.split_once(']').ok_or_else(invalid)?;
        let port = rest.strip_prefix(':').ok_or_else(invalid)?;
        (host, port)
    } else {
        authority.rsplit_once(':').ok_or_else(invalid)?
    };
    let port = port.parse().map_err(|_| invalid())?;
    Ok((host.to_owned(), port))
}

/// Writes a short error response.
async fn respond(stream: &mut TcpStream, status: &str) -> io::Result<()> {
    stream
        .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
        .await
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use svwin_core::outbound::{
        DirectOutbound, NoopProtector, ProtectError, SharedProtector, SocketProtector,
    };
    use svwin_proto::vless::VlessAddress;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{
        find_head_end, host_address, read_head_before, spawn, split_authority, split_head,
    };

    /// Records protected descriptors.
    #[derive(Debug, Default)]
    struct RecordingProtector {
        fds: Mutex<Vec<i32>>,
    }

    impl SocketProtector for RecordingProtector {
        fn protect(&self, fd: std::os::fd::RawFd) -> Result<(), ProtectError> {
            self.fds.lock().expect("lock").push(fd);
            Ok(())
        }
    }

    fn direct(protector: SharedProtector) -> Arc<dyn svwin_core::outbound::Outbound> {
        Arc::new(DirectOutbound::new(protector))
    }

    /// Local server that answers every read with the same bytes.
    async fn echo() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 1024];
            loop {
                let Ok(read) = socket.read(&mut buffer).await else {
                    return;
                };
                if read == 0 || socket.write_all(&buffer[..read]).await.is_err() {
                    return;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn connect_tunnel_is_marked_and_relayed() {
        let target = echo().await;
        let protector = Arc::new(RecordingProtector::default());
        let proxy = spawn(direct(protector.clone())).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");

        let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        client.write_all(request.as_bytes()).await.expect("write");
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.expect("reply");
        assert_eq!(&reply, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        client.write_all(b"ping").await.expect("tunnel write");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).await.expect("tunnel read");
        assert_eq!(&echoed, b"ping");
        assert_eq!(
            protector.fds.lock().expect("lock").len(),
            1,
            "the proxy outbound socket is protected"
        );
    }

    #[tokio::test]
    async fn absolute_form_is_rewritten_to_origin_form() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let request = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 1024];
            let read = socket.read(&mut buffer).await.expect("read");
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
            String::from_utf8_lossy(&buffer[..read]).into_owned()
        });
        let protector = Arc::new(RecordingProtector::default());
        let proxy = spawn(direct(protector.clone())).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        let request_text = format!(
            "GET http://{addr}/sub?token=1 HTTP/1.1\r\nHost: {addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        client
            .write_all(request_text.as_bytes())
            .await
            .expect("write");
        let mut reply = [0u8; 38];
        client.read_exact(&mut reply).await.expect("reply");
        let seen = request.await.expect("server");
        assert!(seen.starts_with("GET /sub?token=1 HTTP/1.1\r\n"), "{seen}");
        assert!(!seen.to_ascii_lowercase().contains("proxy-connection"));
        assert_eq!(protector.fds.lock().expect("lock").len(), 1);
    }

    #[tokio::test]
    async fn no_tunnel_without_a_mark_is_still_relayed() {
        let target = echo().await;
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        let request = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
        client.write_all(request.as_bytes()).await.expect("write");
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.expect("reply");
        client.write_all(b"ok").await.expect("write");
        let mut echoed = [0u8; 2];
        client.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"ok");
    }

    #[test]
    fn head_is_split_at_the_blank_line() {
        let head = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\nleft";
        let end = find_head_end(head).expect("end");
        assert_eq!(&head[end..end + 4], b"\r\n\r\n");
        let (line, headers, rest) = split_head(head).expect("split");
        assert_eq!(line, "CONNECT example.com:443 HTTP/1.1");
        assert_eq!(headers, vec!["Host: example.com"]);
        assert_eq!(rest, b"left");
    }

    #[test]
    fn authority_handles_ipv6_and_ports() {
        assert_eq!(
            split_authority("example.com:443").expect("v4"),
            ("example.com".to_owned(), 443)
        );
        assert_eq!(
            split_authority("[2001:db8::1]:8443").expect("v6"),
            ("2001:db8::1".to_owned(), 8443)
        );
        // The whole u16 port range parses; a port that no one listens on is
        // the dialer's 502, not a parse error.
        assert_eq!(
            split_authority("example.com:0").expect("port 0"),
            ("example.com".to_owned(), 0)
        );
        assert_eq!(
            split_authority("example.com:65535").expect("port max"),
            ("example.com".to_owned(), 65535)
        );
        assert!(split_authority("example.com").is_err());
        assert!(split_authority("example.com:http").is_err());
        assert!(split_authority("example.com:65536").is_err());
        assert!(split_authority("[::1]").is_err());
    }

    #[test]
    fn host_literals_are_not_domains() {
        // `Url::host_str` keeps IPv6 brackets, `split_authority` drops them:
        // both forms must become an address, never a domain named "[::1]".
        let url = url::Url::parse("http://[::1]:8080/v6").expect("url");
        let host = url.host_str().expect("host");
        assert_eq!(host, "[::1]", "the url crate keeps the brackets");
        assert_eq!(
            host_address(host),
            VlessAddress::Ipv6(std::net::Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            host_address("[::1]"),
            VlessAddress::Ipv6(std::net::Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            host_address("::1"),
            VlessAddress::Ipv6(std::net::Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            host_address("127.0.0.1"),
            VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            host_address("example.com"),
            VlessAddress::Domain("example.com".into())
        );
    }

    /// An IPv6 literal in absolute form reaches the target as an address (the
    /// bracketed domain would fail to resolve).
    #[tokio::test]
    async fn absolute_form_ipv6_target_is_dialed_as_an_address() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return; // no IPv6 loopback on this host
        };
        let addr = listener.local_addr().expect("addr");
        let request = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 1024];
            let read = socket.read(&mut buffer).await.expect("read");
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
            String::from_utf8_lossy(&buffer[..read]).into_owned()
        });
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        let text = format!(
            "GET http://[::1]:{}/v6 HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n",
            addr.port(),
            addr.port()
        );
        client.write_all(text.as_bytes()).await.expect("write");
        let mut reply = [0u8; 38];
        client.read_exact(&mut reply).await.expect("reply");
        let seen = request.await.expect("server");
        assert!(seen.starts_with("GET /v6 HTTP/1.1\r\n"), "{seen}");
    }

    /// An absolute-form target with an empty path (non-special scheme) is
    /// forwarded as "/": an origin-form request line never has an empty
    /// target.
    #[tokio::test]
    async fn absolute_form_with_an_empty_path_becomes_root() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let request = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 1024];
            let read = socket.read(&mut buffer).await.expect("read");
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
            String::from_utf8_lossy(&buffer[..read]).into_owned()
        });
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        // `foo` is not a special scheme: the url crate keeps the empty path.
        client
            .write_all(format!("GET foo://{addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .expect("write");
        let mut reply = [0u8; 38];
        client.read_exact(&mut reply).await.expect("reply");
        let seen = request.await.expect("server");
        assert!(seen.starts_with("GET / HTTP/1.1\r\n"), "{seen}");
    }

    /// An oversized head is answered, not silently dropped.
    #[tokio::test]
    async fn oversized_head_is_answered_with_400() {
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        client
            .write_all(&vec![b'A'; 17 * 1024])
            .await
            .expect("write");
        let mut reply = [0u8; 47];
        client.read_exact(&mut reply).await.expect("reply");
        assert_eq!(
            &reply,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
        );
    }

    /// A client that connects and sends nothing is cut at the deadline.
    #[tokio::test]
    async fn a_stalled_head_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accept = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
            let error = read_head_before(&mut socket, deadline)
                .await
                .expect_err("must time out");
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
        });
        let _client = TcpStream::connect(addr).await.expect("connect");
        accept.await.expect("server");
    }

    /// A head that arrives in several writes is reassembled before parsing.
    #[tokio::test]
    async fn a_head_split_across_writes_is_reassembled() {
        let target = echo().await;
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        let request = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
        let (first, second) = request.split_at(10);
        client
            .write_all(first.as_bytes())
            .await
            .expect("first write");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        client
            .write_all(second.as_bytes())
            .await
            .expect("second write");
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.expect("reply");
        client.write_all(b"ping").await.expect("tunnel write");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).await.expect("tunnel read");
        assert_eq!(&echoed, b"ping");
    }

    /// Bytes sent in the same segment as the CONNECT head are tunnel payload.
    #[tokio::test]
    async fn pipelined_payload_after_connect_is_forwarded() {
        let target = echo().await;
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        let request = format!("CONNECT {target} HTTP/1.1\r\n\r\nping");
        client.write_all(request.as_bytes()).await.expect("write");
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.expect("reply");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).await.expect("tunnel read");
        assert_eq!(&echoed, b"ping");
    }

    /// Half-close is relayed both ways: FIN up, the late answer still comes
    /// back down.
    #[tokio::test]
    async fn half_close_through_connect_still_delivers_the_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.expect("read");
            assert_eq!(request, b"ping");
            socket.write_all(b"pong").await.expect("write");
            socket.shutdown().await.expect("shutdown");
        });
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        let request = format!("CONNECT {addr} HTTP/1.1\r\n\r\n");
        client.write_all(request.as_bytes()).await.expect("write");
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.expect("reply");
        client.write_all(b"ping").await.expect("write");
        client.shutdown().await.expect("half close");
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.expect("reply after FIN");
        assert_eq!(&pong, b"pong");
    }

    /// Proxy credentials are hop-by-hop: they belong to this proxy and must
    /// never reach the origin server (RFC 9110 §7.6.1 / RFC 7235 §4.4).
    #[tokio::test]
    async fn proxy_credentials_are_consumed_not_forwarded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let request = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 1024];
            let read = socket.read(&mut buffer).await.expect("read");
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
            String::from_utf8_lossy(&buffer[..read]).into_owned()
        });
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        let text = format!(
            "GET http://{addr}/sub HTTP/1.1\r\nHost: {addr}\r\n\
             Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n"
        );
        client.write_all(text.as_bytes()).await.expect("write");
        let mut reply = [0u8; 38];
        client.read_exact(&mut reply).await.expect("reply");
        let seen = request.await.expect("server");
        let lower = seen.to_ascii_lowercase();
        assert!(seen.starts_with("GET /sub HTTP/1.1\r\n"), "{seen}");
        assert!(!lower.contains("proxy-connection"), "{seen}");
        assert!(!lower.contains("proxy-authorization"), "{seen}");
    }

    /// The handle owns its connections: dropping it closes them instead of
    /// leaving detached relay tasks (and their descriptors) behind.
    #[tokio::test]
    async fn dropping_the_handle_closes_in_flight_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (closed, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 64];
            loop {
                match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = closed.send(());
        });
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
        let request = format!("CONNECT {addr} HTTP/1.1\r\n\r\n");
        client.write_all(request.as_bytes()).await.expect("write");
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.expect("reply");
        drop(proxy);
        tokio::time::timeout(std::time::Duration::from_secs(2), closed_rx)
            .await
            .expect("the connection is closed with the handle")
            .expect("server reports the close");
    }

    /// Every parallel client of the accept loop is served and reaped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_connect_clients_are_all_served() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let target = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    loop {
                        let Ok(read) = socket.read(&mut buffer).await else {
                            return;
                        };
                        if read == 0 || socket.write_all(&buffer[..read]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let proxy = spawn(direct(Arc::new(NoopProtector))).await.expect("proxy");
        let mut clients = tokio::task::JoinSet::new();
        for _ in 0..128 {
            let addr = proxy.addr;
            clients.spawn(async move {
                let mut client = TcpStream::connect(addr).await.expect("connect");
                let request = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
                client.write_all(request.as_bytes()).await.expect("write");
                let mut reply = [0u8; 39];
                client.read_exact(&mut reply).await.expect("reply");
                client.write_all(b"ping").await.expect("tunnel write");
                let mut echoed = [0u8; 4];
                client.read_exact(&mut echoed).await.expect("tunnel read");
                assert_eq!(&echoed, b"ping");
            });
        }
        while let Some(joined) = clients.join_next().await {
            joined.expect("client");
        }
    }
}
