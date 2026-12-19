//! Wire tests for the `header-custom` client dialog.
//!
//! The mock server speaks Xray's server half of the dialog (read the client
//! sequence, answer with the server sequence, then pass payload through), so
//! the client is checked against the documented wire format, not itself.

use std::time::Duration;

use svwin_proto::config::{
    FinalMask, HeaderCustomMask, MaskItem, MaskItemKind, MaskSequence, TcpMask,
};

use super::{MaskError, apply_client_mask, client_dialog};

/// The mask of the M22 server (T266): a fake TLS record prefix each way.
const M22_CLIENT: [u8; 10] = [0x16, 0x03, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x45];
const M22_SERVER: [u8; 10] = [0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00];

fn item(kind: MaskItemKind) -> MaskItem {
    MaskItem {
        delay_ms: (0, 0),
        kind,
        save: None,
    }
}

fn bytes(packet: &[u8]) -> MaskItem {
    item(MaskItemKind::Bytes(packet.to_vec()))
}

fn sequence(items: Vec<MaskItem>) -> MaskSequence {
    MaskSequence { items }
}

fn m22() -> HeaderCustomMask {
    HeaderCustomMask {
        clients: vec![sequence(vec![bytes(&M22_CLIENT)])],
        servers: vec![sequence(vec![bytes(&M22_SERVER)])],
        errors: Vec::new(),
    }
}

#[tokio::test]
async fn m22_dialog_sends_and_checks_the_xray_header() {
    let mask = m22();
    let (mut client, mut server) = tokio::io::duplex(256);
    let mock = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut header = [0u8; 10];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(header, M22_CLIENT[..10]);
        server.write_all(&M22_SERVER).await.unwrap();
        let mut payload = [0u8; 4];
        server.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ping");
        server.write_all(b"pong").await.unwrap();
    });

    client_dialog(&mut client, &mask, Duration::from_secs(1))
        .await
        .expect("dialog");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    mock.await.unwrap();
}

#[tokio::test]
async fn fragment_layer_is_skipped_and_header_custom_still_runs() {
    let mask = FinalMask {
        tcp: vec![TcpMask::Fragment, TcpMask::HeaderCustom(m22())],
    };
    let (mut client, mut server) = tokio::io::duplex(256);
    let mock = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut header = [0u8; 10];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(header, M22_CLIENT[..10]);
        server.write_all(&M22_SERVER).await.unwrap();
    });
    apply_client_mask(&mut client, &mask, Duration::from_secs(1))
        .await
        .expect("mask");
    mock.await.unwrap();
}

#[tokio::test]
async fn empty_mask_leaves_the_stream_untouched() {
    let (mut client, mut server) = tokio::io::duplex(64);
    apply_client_mask(&mut client, &FinalMask::default(), Duration::from_secs(1))
        .await
        .expect("mask");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.write_all(b"raw").await.unwrap();
    let mut buf = [0u8; 3];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"raw");
}

#[tokio::test]
async fn wrong_server_header_is_a_typed_mismatch() {
    let mask = m22();
    let (mut client, mut server) = tokio::io::duplex(256);
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut header = [0u8; 10];
        server.read_exact(&mut header).await.unwrap();
        server.write_all(&[0xffu8; 10]).await.unwrap();
        // Keep the peer open while the client reports the mismatch.
        let mut rest = [0u8; 1];
        let _ = server.read(&mut rest).await;
    });
    match client_dialog(&mut client, &mask, Duration::from_secs(1)).await {
        Err(MaskError::Mismatch { expected, got }) => {
            assert_eq!(expected, "16030300050200000100");
            assert_eq!(got, "ffffffffffffffffffff");
        }
        other => panic!("expected a mismatch, got {other:?}"),
    }
}

#[tokio::test]
async fn silent_server_times_out_with_the_expected_length() {
    let mask = m22();
    let (mut client, server) = tokio::io::duplex(256);
    match client_dialog(&mut client, &mask, Duration::from_millis(50)).await {
        Err(MaskError::Timeout { expected, after }) => {
            assert_eq!(expected, 10);
            assert_eq!(after, Duration::from_millis(50));
        }
        other => panic!("expected a timeout, got {other:?}"),
    }
    drop(server);
}

#[tokio::test]
async fn capture_then_reuse_roundtrip() {
    let mask = HeaderCustomMask {
        clients: vec![sequence(vec![
            MaskItem {
                delay_ms: (0, 0),
                kind: MaskItemKind::Random {
                    len: 4,
                    min: 0,
                    max: 255,
                },
                save: Some("nonce".to_owned()),
            },
            bytes(&[0xaa]),
        ])],
        servers: vec![sequence(vec![MaskItem {
            delay_ms: (0, 0),
            kind: MaskItemKind::Reuse("nonce".to_owned()),
            save: None,
        }])],
        errors: Vec::new(),
    };
    let (mut client, mut server) = tokio::io::duplex(256);
    let mock = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut sent = [0u8; 5];
        server.read_exact(&mut sent).await.unwrap();
        assert_eq!(sent[4], 0xaa);
        server.write_all(&sent[..4]).await.unwrap();
    });
    client_dialog(&mut client, &mask, Duration::from_secs(1))
        .await
        .expect("dialog");
    mock.await.unwrap();
}

#[tokio::test]
async fn random_item_writes_the_configured_length_within_range() {
    let mask = HeaderCustomMask {
        clients: vec![sequence(vec![item(MaskItemKind::Random {
            len: 8,
            min: 7,
            max: 9,
        })])],
        servers: Vec::new(),
        errors: Vec::new(),
    };
    let (mut client, mut server) = tokio::io::duplex(64);
    client_dialog(&mut client, &mask, Duration::from_secs(1))
        .await
        .expect("dialog");
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 8];
    server.read_exact(&mut buf).await.unwrap();
    assert!(buf.iter().all(|byte| (7..=9).contains(byte)), "{buf:?}");
}

/// The `delay` range is a `(u32, u32)` straight from the config: a full-range
/// value must not overflow the span arithmetic (it wrapped to zero in `u32`
/// and the modulo panicked).
#[test]
fn full_delay_range_does_not_overflow_the_span() {
    let delay = super::random_between(0, u32::MAX);
    assert!(delay <= u64::from(u32::MAX), "{delay}");
}

/// `rand` is a config-driven `u32`: a huge value must be a typed error instead
/// of an attacker-chosen allocation. `64 KiB` is the cap `random_bytes`
/// enforces (`MAX_RANDOM_LEN`), one byte past it must already fail.
#[test]
fn oversized_random_item_is_a_typed_error() {
    match super::random_bytes(64 * 1024 + 1, 0, 255) {
        Err(MaskError::Random(message)) => assert!(message.contains("exceeds"), "{message}"),
        Err(other) => panic!("unexpected error {other:?}"),
        Ok(bytes) => panic!("allocated {} bytes instead of failing", bytes.len()),
    }
}

/// The read path allocates the configured `rand` length as a buffer: the
/// same limit as the write path must reject an oversized server item before
/// the allocation (the config value is a `u32`, up to 4 GiB).
#[tokio::test]
async fn oversized_random_server_item_is_a_typed_error() {
    let mask = HeaderCustomMask {
        clients: Vec::new(),
        servers: vec![sequence(vec![item(MaskItemKind::Random {
            len: 1024 * 1024,
            min: 0,
            max: 255,
        })])],
        errors: Vec::new(),
    };
    let (mut client, _server) = tokio::io::duplex(64);
    match client_dialog(&mut client, &mask, Duration::from_millis(50)).await {
        Err(MaskError::Random(message)) => assert!(message.contains("exceeds"), "{message}"),
        other => panic!("expected a typed random error, got {other:?}"),
    }
}

#[tokio::test]
async fn unknown_reuse_variable_is_reported_before_reading() {
    let mask = HeaderCustomMask {
        clients: Vec::new(),
        servers: vec![sequence(vec![MaskItem {
            delay_ms: (0, 0),
            kind: MaskItemKind::Reuse("missing".to_owned()),
            save: None,
        }])],
        errors: Vec::new(),
    };
    let (mut client, _server) = tokio::io::duplex(64);
    match client_dialog(&mut client, &mask, Duration::from_secs(1)).await {
        Err(MaskError::UnknownVariable(name)) => assert_eq!(name, "missing"),
        other => panic!("expected an unknown variable, got {other:?}"),
    }
}

#[tokio::test]
async fn delayed_items_flush_and_still_arrive_in_order() {
    let mask = HeaderCustomMask {
        clients: vec![sequence(vec![
            MaskItem {
                delay_ms: (1, 1),
                kind: MaskItemKind::Bytes(vec![0x01]),
                save: None,
            },
            bytes(&[0x02]),
        ])],
        servers: Vec::new(),
        errors: Vec::new(),
    };
    let (mut client, mut server) = tokio::io::duplex(64);
    client_dialog(&mut client, &mask, Duration::from_secs(1))
        .await
        .expect("dialog");
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 2];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, [0x01, 0x02]);
}
