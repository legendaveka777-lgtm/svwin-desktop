//! Minimal tokio adapter over `rustls::ClientConnection`.
//!
//! `tokio-rustls` is tied to upstream rustls types, so the REALITY spike uses
//! this ~150-line adapter instead (design: `docs/design/reality.md` §2.5).

use std::io::{self, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use rustls::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const READ_CHUNK: usize = 16 * 1024;

pub struct TlsStream<S> {
    conn: ClientConnection,
    sock: S,
    read_buf: Box<[u8]>,
    read_start: usize,
    read_end: usize,
    pending_out: Vec<u8>,
    pending_out_off: usize,
}

impl<S> TlsStream<S> {
    pub fn new(sock: S, conn: ClientConnection) -> Self {
        Self {
            conn,
            sock,
            read_buf: vec![0u8; READ_CHUNK].into_boxed_slice(),
            read_start: 0,
            read_end: 0,
            pending_out: Vec::new(),
            pending_out_off: 0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// Drives the TLS handshake to completion.
    ///
    /// Both directions are driven: when the write side is blocked (small
    /// socket buffer, peer not reading yet) the handshake can still progress
    /// by reading the peer's flight, which in turn unblocks the peer's writes.
    pub async fn handshake(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            loop {
                match self.poll_flush_tls(cx) {
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                    Poll::Pending => {
                        if !self.conn.wants_read() {
                            return Poll::Pending;
                        }
                        match self.poll_read_tls(cx) {
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => continue,
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                }
                if !self.conn.is_handshaking() {
                    return Poll::Ready(Ok(()));
                }
                match self.poll_read_tls(cx) {
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await
    }

    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.pending_out_off < self.pending_out.len() {
                match Pin::new(&mut self.sock)
                    .poll_write(cx, &self.pending_out[self.pending_out_off..])
                {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(n)) => self.pending_out_off += n,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.pending_out.clear();
            self.pending_out_off = 0;
            if !self.conn.wants_write() {
                return Poll::Ready(Ok(()));
            }
            self.conn
                .write_tls(&mut self.pending_out)
                .map_err(io::Error::other)?;
        }
    }

    fn poll_read_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.conn.wants_read() {
            return Poll::Ready(Ok(()));
        }
        if self.read_start == self.read_end {
            let mut buf = ReadBuf::new(&mut self.read_buf);
            ready!(Pin::new(&mut self.sock).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.read_start = 0;
            self.read_end = n;
        }
        // read_tls may consume fewer bytes than offered (its internal buffer
        // can be smaller); the remainder must stay for the next call.
        let consumed = self
            .conn
            .read_tls(&mut &self.read_buf[self.read_start..self.read_end])
            .map_err(io::Error::other)?;
        self.read_start += consumed;
        self.conn.process_new_packets().map_err(io::Error::other)?;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.conn.reader().read(buf.initialize_unfilled()) {
                Ok(0) => {}
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
            if !this.conn.wants_read() {
                // Peer closed cleanly and rustls has no plaintext left.
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_read_tls(cx))?;
            ready!(this.poll_flush_tls(cx))?;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Accept plaintext into rustls first. Whatever `n` we return here is
        // consumed from the caller's buffer, so we must never report Pending
        // after a successful write: the AsyncWrite contract would make the
        // caller resend bytes rustls already owns (duplication).
        let n = this.conn.writer().write(buf)?;
        match this.poll_flush_tls(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            // Bytes were already consumed: never report Pending after this.
            _ if n > 0 => Poll::Ready(Ok(n)),
            // Nothing consumed and the socket is not writable: safe to wait.
            Poll::Pending => Poll::Pending,
            // Nothing consumed but rustls' buffer was drained: retry once.
            Poll::Ready(Ok(())) => Poll::Ready(this.conn.writer().write(buf)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_tls(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.conn.send_close_notify();
        ready!(this.poll_flush_tls(cx))?;
        Pin::new(&mut this.sock).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{
        ClientConfig, DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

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
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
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
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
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

    fn pem_der(pem: &str, label: &str) -> Vec<u8> {
        use base64::Engine;
        let body = pem
            .split(&format!("-----BEGIN {label}-----"))
            .nth(1)
            .and_then(|rest| rest.split(&format!("-----END {label}-----")).next())
            .expect("PEM block");
        base64::engine::general_purpose::STANDARD
            .decode(body.split_whitespace().collect::<String>())
            .expect("base64")
    }

    async fn server_loop(mut io: DuplexStream, config: Arc<ServerConfig>) -> Vec<u8> {
        let mut conn = ServerConnection::new(config).expect("server connection");
        let mut received = Vec::new();
        let mut pending = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            while conn.wants_write() {
                let mut out = Vec::new();
                conn.write_tls(&mut out).expect("write_tls");
                io.write_all(&out).await.expect("server write");
            }
            loop {
                match conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return received,
                }
            }
            if !conn.wants_read() {
                return received;
            }
            if pending.is_empty() {
                match io.read(&mut buf).await {
                    Ok(0) => return received,
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                    Err(_) => return received,
                }
            }
            let consumed = conn.read_tls(&mut &pending[..]).expect("read_tls");
            pending.drain(..consumed);
            conn.process_new_packets().expect("process_new_packets");
        }
    }

    /// Backpressure regression: with a tiny duplex buffer the socket reports
    /// Pending mid-write. `poll_write` must only return Pending when it has
    /// consumed nothing, otherwise `write_all` resends the same bytes and the
    /// peer receives duplicated data.
    #[tokio::test]
    async fn backpressure_does_not_duplicate_bytes() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_config = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(pem_der(TEST_CERT, "CERTIFICATE"))],
                PrivateKeyDer::Pkcs8(pem_der(TEST_KEY, "PRIVATE KEY").into()),
            )
            .expect("server cert");
        // The test server driver only reads after the handshake; keep it from
        // blocking on post-handshake NewSessionTicket writes.
        server_config.send_tls13_tickets = 0;

        let (client_io, server_io) = tokio::io::duplex(64);
        let server = tokio::spawn(server_loop(server_io, Arc::new(server_config)));

        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = rustls::client::Resumption::disabled();
        let conn = ClientConnection::new(
            Arc::new(client_config),
            rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client connection");
        let mut client = TlsStream::new(client_io, conn);
        client.handshake().await.expect("client handshake");

        // Much larger than both the duplex buffer and rustls' send buffer.
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.expect("client write");
        client.flush().await.expect("client flush");
        client.shutdown().await.expect("client shutdown");

        let received = server.await.expect("server task");
        assert_eq!(received.len(), payload.len(), "byte count");
        assert_eq!(received, payload, "no duplicated or reordered bytes");
    }
}
