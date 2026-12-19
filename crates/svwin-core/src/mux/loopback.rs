//! Loopback tests of Mux.Cool over the real VMess and Trojan outbounds.
//!
//! Unlike [`super::interop`], nothing here needs Xray: the proxy server side
//! is a local test server (`spawn_vmess_mux_server` in the VMess tests,
//! `spawn_trojan_mux_server` in the Trojan tests) that terminates the proxy
//! protocol and serves mux echo frames. The mux client still speaks to a real
//! `VmessOutbound`/`TrojanOutbound` carrier, so framing, records and the mux
//! session pool are exercised end to end.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use svwin_proto::config::{Endpoint, SecretString, VmessCipher};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use uuid::Uuid;

use super::*;
use crate::outbound::NoopProtector;
use crate::outbound::trojan::TrojanOutbound;
use crate::outbound::trojan::tests::spawn_trojan_mux_server;
use crate::outbound::vmess::VmessOutbound;
use crate::outbound::vmess::tests::spawn_vmess_mux_server;

const TROJAN_PASSWORD: &str = "mux-loopback-secret";
const VMESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

fn tcp_target() -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 8080,
    }
}

/// Four 64 KiB streams over one physical connection; every stream checks its
/// echoed bytes, the mux layer has to keep each stream's order.
async fn four_streams_share_one_carrier(mux: &Arc<MuxOutbound>, opens: &AtomicUsize) {
    let mut tasks = JoinSet::new();
    for stream_index in 0..4u32 {
        let mux = Arc::clone(mux);
        tasks.spawn(async move {
            let mut stream = mux.connect(tcp_target()).await.expect("mux stream");
            let payload: Vec<u8> = (0..64 * 1024u32)
                .map(|index| ((index * 31 + stream_index * 7) % 251) as u8)
                .collect();
            let expected = payload.clone();
            stream.write_all(&payload).await.expect("write payload");
            let mut echoed = vec![0u8; expected.len()];
            stream.read_exact(&mut echoed).await.expect("read echo");
            assert_eq!(echoed, expected, "stream {stream_index} round trip");
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.expect("stream task");
    }
    assert_eq!(
        opens.load(Ordering::SeqCst),
        1,
        "four streams must share one mux session"
    );
}

/// Closes half of the streams, checks the rest keep working and that a new
/// stream reuses the same physical connection.
async fn half_close_and_reuse(mux: &Arc<MuxOutbound>, opens: &AtomicUsize) {
    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(mux.connect(tcp_target()).await.expect("mux stream"));
    }

    // Half-close two streams: the End frame must flush the echoed payload and
    // then close the read side without disturbing the other sessions.
    for mut stream in streams.drain(..2) {
        stream
            .write_all(b"closing")
            .await
            .expect("write before end");
        stream.shutdown().await.expect("half close");
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.expect("read to end");
        assert_eq!(echoed, b"closing", "the echo survives the half close");
    }

    for mut stream in streams {
        stream.write_all(b"still alive").await.expect("write");
        let mut echoed = [0u8; 11];
        stream.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"still alive");
    }

    let mut reused = mux.connect(tcp_target()).await.expect("reused stream");
    reused.write_all(b"reuse").await.expect("write");
    let mut echoed = [0u8; 5];
    reused.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"reuse");
    assert_eq!(
        opens.load(Ordering::SeqCst),
        1,
        "a closed stream must not retire the mux session"
    );
}

#[tokio::test]
async fn vmess_loopback_four_streams_and_reuse() {
    let (addr, opens) = spawn_vmess_mux_server().await;
    let outbound = VmessOutbound::new_with_endpoint(
        endpoint(addr),
        Uuid::parse_str(VMESS_UUID).expect("test uuid"),
        VmessCipher::Auto,
        None,
        Arc::new(NoopProtector),
    )
    .expect("vmess outbound");
    let mux = Arc::new(MuxOutbound::new(
        Arc::new(outbound) as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
    ));
    four_streams_share_one_carrier(&mux, &opens).await;
    half_close_and_reuse(&mux, &opens).await;
}

#[tokio::test]
async fn trojan_loopback_four_streams_and_reuse() {
    let (addr, opens) = spawn_trojan_mux_server(TROJAN_PASSWORD).await;
    let outbound = TrojanOutbound::new_plain(
        endpoint(addr),
        SecretString::new(TROJAN_PASSWORD),
        Arc::new(NoopProtector),
    );
    let mux = Arc::new(MuxOutbound::new(
        Arc::new(outbound) as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
    ));
    four_streams_share_one_carrier(&mux, &opens).await;
    half_close_and_reuse(&mux, &opens).await;
}
