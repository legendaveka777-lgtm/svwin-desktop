//! End-to-end VLESS handshake over a real tokio TCP socket.
//!
//! The test server speaks just enough VLESS: it reads the request header,
//! answers with a response header and echoes the payload back. No TLS here;
//! TLS is a separate transport task.

use bytes::{Bytes, BytesMut};
use svwin_proto::vless::{
    VlessAddress, VlessCommand, VlessError, VlessRequestHeader, VlessResponseHeader,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

fn sample_uuid() -> Uuid {
    Uuid::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ])
}

/// Reads one request header, returning it with the bytes already read past it.
async fn read_request_header(stream: &mut TcpStream) -> (VlessRequestHeader, Bytes) {
    let mut buf = BytesMut::new();
    let mut chunk = [0u8; 64];
    loop {
        let mut bytes = Bytes::copy_from_slice(&buf);
        match VlessRequestHeader::decode(&mut bytes) {
            Ok(header) => {
                let consumed = buf.len() - bytes.len();
                let leftover = buf.split_off(consumed).freeze();
                return (header, leftover);
            }
            Err(VlessError::Short) => {}
            Err(error) => panic!("invalid request header: {error}"),
        }
        let read = stream.read(&mut chunk).await.expect("read request");
        assert!(read > 0, "connection closed before the request header");
        buf.extend_from_slice(&chunk[..read]);
    }
}

/// Reads one response header, returning it with the bytes already read past it.
async fn read_response_header(stream: &mut TcpStream) -> (VlessResponseHeader, Bytes) {
    let mut buf = BytesMut::new();
    let mut chunk = [0u8; 64];
    loop {
        let mut bytes = Bytes::copy_from_slice(&buf);
        match VlessResponseHeader::decode(&mut bytes) {
            Ok(header) => {
                let consumed = buf.len() - bytes.len();
                let leftover = buf.split_off(consumed).freeze();
                return (header, leftover);
            }
            Err(VlessError::Short) => {}
            Err(error) => panic!("invalid response header: {error}"),
        }
        let read = stream.read(&mut chunk).await.expect("read response");
        assert!(read > 0, "connection closed before the response header");
        buf.extend_from_slice(&chunk[..read]);
    }
}

async fn serve(listener: TcpListener) {
    let (mut stream, _) = listener.accept().await.expect("accept");
    let (header, leftover) = read_request_header(&mut stream).await;
    assert_eq!(header.version, 0);
    assert_eq!(header.uuid, sample_uuid());
    assert_eq!(header.command, VlessCommand::Tcp);
    assert_eq!(header.port, 443);
    assert_eq!(header.address, VlessAddress::Domain("example.com".into()));

    let mut response = BytesMut::new();
    VlessResponseHeader {
        version: 0,
        addons: vec![0x01],
    }
    .encode(&mut response)
    .expect("encode response");
    stream.write_all(&response).await.expect("write response");

    // The client may have sent payload together with the header.
    if !leftover.is_empty() {
        stream
            .write_all(&leftover)
            .await
            .expect("echo early payload");
    }

    let mut payload = [0u8; 1024];
    loop {
        let read = stream.read(&mut payload).await.expect("read payload");
        if read == 0 {
            break;
        }
        stream
            .write_all(&payload[..read])
            .await
            .expect("echo payload");
    }
}

#[tokio::test]
async fn vless_header_and_echo_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local addr");
    let server = tokio::spawn(serve(listener));

    let mut stream = TcpStream::connect(address).await.expect("connect");
    let header = VlessRequestHeader {
        version: 0,
        uuid: sample_uuid(),
        addons: Vec::new(),
        command: VlessCommand::Tcp,
        port: 443,
        address: VlessAddress::Domain("example.com".into()),
    };
    let mut request = BytesMut::new();
    header.encode(&mut request).expect("encode request");
    request.extend_from_slice(b"hello");
    stream.write_all(&request).await.expect("write request");

    let (response, leftover) = read_response_header(&mut stream).await;
    assert_eq!(
        response,
        VlessResponseHeader {
            version: 0,
            addons: vec![0x01],
        }
    );

    let mut echo = Vec::from(&leftover[..]);
    while echo.len() < 5 {
        let mut chunk = [0u8; 5];
        let read = stream.read(&mut chunk).await.expect("read echo");
        assert!(read > 0, "connection closed before the echo");
        echo.extend_from_slice(&chunk[..read]);
    }
    assert_eq!(echo, b"hello");

    drop(stream);
    server.await.expect("server task");
}
