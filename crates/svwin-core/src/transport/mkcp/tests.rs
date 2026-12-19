//! mKCP tests: KCP state machine, packet codec and full UDP echo sessions.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use svwin_proto::config::{MkcpHeader, MkcpOptions, SecretString, TransportKind};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::timeout;

use super::*;
use crate::outbound::vless::VlessOutbound;
use crate::outbound::{NoopProtector, Target};

fn kcp_params(conv: u16) -> KcpParams {
    KcpParams {
        conv,
        mtu: 576,
        interval: 10,
        snd_wnd: 32,
        rcv_wnd: 128,
        nodelay: true,
        fast_resend: 2,
        congestion: false,
    }
}

fn test_config(conv: u16) -> MkcpConfig {
    MkcpConfig {
        conv,
        mtu: 576,
        interval: Duration::from_millis(10),
        snd_wnd: 32,
        rcv_wnd: 128,
        nodelay: true,
        fast_resend: 2,
        congestion: false,
        header: MkcpHeader::Srtp,
        key: Some([7u8; 16]),
        keepalive: Duration::from_secs(15),
        idle_timeout: Duration::from_millis(400),
        snd_queue_limit: 32,
        snd_channel: 8,
        rcv_channel: 8,
    }
}

/// Runs an echo peer: everything read from the KCP stream is written back.
async fn spawn_echo(config: MkcpConfig) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = socket.local_addr().expect("echo addr");
    let server = MkcpStream::from_socket(socket, config).expect("start echo");
    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(server);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(len) => {
                    if writer.write_all(&buf[..len]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    addr
}

/// UDP relay that drops the first `drop_c2s` client packets and the first
/// `drop_s2c` server packets, simulating loss without touching the peers.
async fn spawn_lossy_relay(server: SocketAddr, drop_c2s: usize, drop_s2c: usize) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind relay");
    let addr = socket.local_addr().expect("relay addr");
    tokio::spawn(async move {
        let mut client: Option<SocketAddr> = None;
        let mut dropped_c2s = 0usize;
        let mut dropped_s2c = 0usize;
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if from == server {
                let Some(client) = client else {
                    continue;
                };
                if dropped_s2c < drop_s2c {
                    dropped_s2c += 1;
                    continue;
                }
                let _ = socket.send_to(&buf[..len], client).await;
            } else {
                client = Some(from);
                if dropped_c2s < drop_c2s {
                    dropped_c2s += 1;
                    continue;
                }
                let _ = socket.send_to(&buf[..len], server).await;
            }
        }
    });
    addr
}

fn xorshift(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII hex");
            u8::from_str_radix(pair, 16).expect("hex digit")
        })
        .collect()
}

/// One DATA segment captured from Xray 26.10.31 on the wire (mKCP with
/// `seed = "testseed"` and the SRTP header), and its plaintext.
const XRAY_WIRE: &str = "00000001a59eaed8389639562bf2291cd1222153b35aafb3fb07df2713417f0a63f69c286e1e71d2784d0538e9dba1301202f3e42d6fc500bfde2afb95ef86be8f963f04200bd04d1895509cc466ff9572c23ac0696ebb5175f78389a79e6c0b8c686934f69a9a98c4e905b625642ae222ca0353214d17cff28a54eed5cbac4a953ce6c4db7e5b518fbe9ad12747430032be493a9b006f673c9af5d2868d52f58c4f4764eb4f617325b82b3977815a6e5002";
const XRAY_PLAIN: &str = "055d01000000000100000000000000000080002f6f6c1e3a4b4c5d8e9f00112233445500010050020b6578616d706c652e636f6d474554202f20485454502f312e310d0a486f73743a206578616d706c652e636f6d0d0a557365722d4167656e743a206375726c2f382e32342e300d0a4163636570743a202a2f2a0d0a436f6e6e656374696f6e3a20636c6f73650d0a0d0a";

#[test]
fn xray_wire_datagram_decodes_to_the_golden_segment() {
    let codec = PacketCodec::new(MkcpHeader::Srtp, Some(derive_key("testseed").expect("key")));
    let plain = codec.open(&hex(XRAY_WIRE)).expect("AEAD/header layout");
    assert_eq!(plain, hex(XRAY_PLAIN));

    let (segment, rest) = decode_segment(&plain).expect("segment");
    assert!(rest.is_empty());
    let WireSegment::Data(segment) = segment else {
        panic!("expected a data segment");
    };
    assert_eq!(segment.conv, 0x055d);
    assert_eq!(segment.option, 0);
    assert_eq!(segment.ts, 1);
    assert_eq!(segment.sn, 0);
    assert_eq!(segment.una, 0);
    assert_eq!(segment.data, plain[18..].to_vec());

    let mut reencoded = Vec::new();
    encode_data(
        &mut reencoded,
        segment.conv,
        segment.option,
        segment.ts,
        segment.sn,
        segment.una,
        &segment.data,
    );
    assert_eq!(reencoded, plain);
}

#[test]
fn xray_ack_golden() {
    // An ACK produced by Xray 26.10.31 for sequence number 0 (ts 1), captured
    // in the lab: conv 0x1234, absolute window 776, rnext 0.
    let raw = hex("123400000000030800000000000000010100000000");
    let (segment, rest) = decode_segment(&raw).expect("ack");
    assert!(rest.is_empty());
    let WireSegment::Ack(ack) = segment else {
        panic!("expected an ACK segment");
    };
    assert_eq!(
        ack,
        AckSegment {
            conv: 0x1234,
            option: 0,
            wnd: 776,
            rnext: 0,
            ts: 1,
            numbers: vec![0],
        }
    );
    let mut reencoded = Vec::new();
    ack.encode(&mut reencoded);
    assert_eq!(reencoded, raw);
}

#[test]
fn cmd_segments_round_trip() {
    for cmd in [CMD_PING, CMD_TERMINATE] {
        let segment = CmdSegment {
            conv: 0x1234,
            cmd,
            option: OPTION_CLOSE,
            snext: 7,
            rnext: 9,
            rto: 250,
        };
        let mut encoded = Vec::new();
        segment.encode(&mut encoded);
        assert_eq!(encoded.len(), CMD_OVERHEAD);
        let (decoded, rest) = decode_segment(&encoded).expect("decode");
        assert!(rest.is_empty());
        assert_eq!(decoded, WireSegment::Cmd(segment));
    }
}

#[test]
fn truncated_and_lying_segments_are_rejected() {
    let mut encoded = Vec::new();
    encode_data(&mut encoded, 1, 0, 2, 3, 4, b"hello");
    assert!(decode_segment(&encoded[..encoded.len() - 1]).is_none());
    assert!(decode_segment(&[]).is_none());
    assert!(decode_segment(&[0u8; 3]).is_none());
    // A declared length larger than the datagram is rejected, not indexed.
    let mut lying = encoded.clone();
    lying[16..18].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(decode_segment(&lying).is_none());
    // Unknown command.
    let mut unknown = encoded.clone();
    unknown[2] = 0xFF;
    assert!(decode_segment(&unknown).is_none());
}

#[test]
fn handshake_acknowledges_segments() {
    let mut a = Kcp::new(kcp_params(11));
    let mut b = Kcp::new(kcp_params(11));
    a.send(b"hello");

    let mut now = 0u32;
    for _ in 0..20 {
        now += 10;
        a.update(now);
        for packet in a.take_output() {
            b.input(&packet).expect("b input");
        }
        b.update(now);
        for packet in b.take_output() {
            a.input(&packet).expect("a input");
        }
    }

    assert_eq!(b.recv(), Some(b"hello".to_vec()));
    assert_eq!(a.wait_snd(), 0);
}

#[test]
fn download_sending_next_does_not_discard_our_unacked_segments() {
    // A is downloading a lot from B while A's own request is lost. Until the
    // request is checked, only A's ACKs reach B: B's SendingNext grows with
    // the download and must not be mistaken for an acknowledgement of A's
    // segments.
    let mut a = Kcp::new(kcp_params(30));
    let mut b = Kcp::new(kcp_params(30));
    a.send(b"request");
    // Larger than the window: B keeps sending after the ACKs, each data
    // segment carrying its growing SendingNext.
    b.send(&vec![7u8; 64 * 1024]);

    let mut now = 0u32;
    let mut checked = false;
    for _ in 0..400 {
        now += 10;
        a.update(now);
        b.update(now);
        for packet in a.take_output() {
            if checked {
                let _ = b.input(&packet);
                continue;
            }
            // Download asymmetry: A's data is lost, only its ACKs reach B.
            let mut filtered = Vec::new();
            let mut data = &packet[..];
            while !data.is_empty() {
                let Some((segment, rest)) = decode_segment(data) else {
                    break;
                };
                match segment {
                    WireSegment::Data(_) => {}
                    WireSegment::Ack(ack) => ack.encode(&mut filtered),
                    WireSegment::Cmd(cmd) => cmd.encode(&mut filtered),
                }
                data = rest;
            }
            if !filtered.is_empty() {
                let _ = b.input(&filtered);
            }
        }
        for packet in b.take_output() {
            let _ = a.input(&packet);
            if !checked && b.snd_una > 1 {
                checked = true;
                assert!(
                    a.snd_buf.iter().any(|segment| segment.sn == 0),
                    "SendingNext discarded an unacknowledged segment"
                );
            }
        }
    }
    assert!(checked, "the peer never advanced its SendingNext");
    let mut received = Vec::new();
    while let Some(chunk) = b.recv() {
        received.extend_from_slice(&chunk);
    }
    assert_eq!(
        received, b"request",
        "the lost segment was never retransmitted"
    );
}

#[test]
fn cmd_rnext_clears_send_buffer_and_snext_clears_acks() {
    let mut a = Kcp::new(kcp_params(31));
    a.update(0);
    a.send(b"request");
    a.update(10);
    let _ = a.take_output();
    assert_eq!(a.snd_buf.len(), 1);

    a.acklist.push((0, 5));
    a.acklist.push((9, 5));
    // Peer's SendingNext is high but ReceivingNext is 0: it received nothing
    // from us. Only the ACK list may be pruned.
    let mut packet = Vec::new();
    CmdSegment {
        conv: 31,
        cmd: CMD_PING,
        option: 0,
        snext: 9,
        rnext: 0,
        rto: 100,
    }
    .encode(&mut packet);
    a.input(&packet).expect("input");
    assert_eq!(a.snd_buf.len(), 1, "rnext=0 acknowledges nothing");
    assert_eq!(a.acklist, vec![(9, 5)]);

    // ReceivingNext = 1 cumulatively acknowledges our segment 0.
    let mut packet = Vec::new();
    CmdSegment {
        conv: 31,
        cmd: CMD_PING,
        option: 0,
        snext: 9,
        rnext: 1,
        rto: 100,
    }
    .encode(&mut packet);
    a.input(&packet).expect("input");
    assert!(a.snd_buf.is_empty());
    assert_eq!(a.snd_una, 1);
}

#[test]
fn large_message_is_fragmented_and_reassembled() {
    let params = KcpParams {
        mtu: 200,
        ..kcp_params(12)
    };
    let mut a = Kcp::new(params);
    let mut b = Kcp::new(params);
    let mss = params.mtu - DATA_OVERHEAD;
    let payload: Vec<u8> = (0..(mss * 3 + 20)).map(|i| (i % 251) as u8).collect();
    a.send(&payload);

    let mut now = 0u32;
    let mut received = Vec::new();
    for _ in 0..60 {
        now += 10;
        a.update(now);
        for packet in a.take_output() {
            b.input(&packet).expect("b input");
        }
        b.update(now);
        for packet in b.take_output() {
            a.input(&packet).expect("a input");
        }
        while let Some(chunk) = b.recv() {
            received.extend_from_slice(&chunk);
        }
    }

    assert_eq!(received, payload);
}

#[test]
fn packet_codec_round_trip_and_wrong_key() {
    let mut sender = PacketCodec::new(MkcpHeader::Srtp, Some([3u8; 16]));
    let receiver = PacketCodec::new(MkcpHeader::Srtp, Some([3u8; 16]));
    let sealed = sender.seal(b"payload").expect("seal");
    // The SRTP header of Xray 26.10.31: zero magic, counter starting at 1.
    assert_eq!(&sealed[..4], &[0, 0, 0, 1]);
    assert_eq!(receiver.open(&sealed), Some(b"payload".to_vec()));

    let wrong = PacketCodec::new(MkcpHeader::Srtp, Some([4u8; 16]));
    assert_eq!(wrong.open(&sealed), None);

    let second = sender.seal(b"payload").expect("seal");
    let first_number = u16::from_be_bytes([sealed[2], sealed[3]]);
    let second_number = u16::from_be_bytes([second[2], second[3]]);
    assert_eq!(first_number.wrapping_add(1), second_number);
}

#[test]
fn corrupted_segments_do_not_panic() {
    let mut kcp = Kcp::new(kcp_params(0x3344));
    let mut state = 0x9E37_79B9u32;
    for _ in 0..2000 {
        let len = (xorshift(&mut state) % 128) as usize;
        let mut data = vec![0u8; len];
        for byte in &mut data {
            *byte = xorshift(&mut state) as u8;
        }
        let _ = kcp.input(&data);
    }

    let mut lying = Vec::new();
    encode_data(&mut lying, 0x3344, 0, 1, 1, 0, b"");
    lying[16..18].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(kcp.input(&lying).is_err());
    assert!(kcp.input(&[0u8; 3]).is_err());

    let codec = PacketCodec::new(MkcpHeader::Srtp, Some([1u8; 16]));
    for _ in 0..1000 {
        let len = (xorshift(&mut state) % 160) as usize;
        let mut data = vec![0u8; len];
        for byte in &mut data {
            *byte = xorshift(&mut state) as u8;
        }
        let _ = codec.open(&data);
    }
}

#[tokio::test]
async fn echo_over_mkcp() {
    let server = spawn_echo(test_config(7)).await;
    let mut client = MkcpStream::connect_addr(server, test_config(7))
        .await
        .expect("connect");
    client.write_all(b"hello mkcp").await.expect("write");
    let mut buf = [0u8; 10];
    timeout(Duration::from_secs(5), client.read_exact(&mut buf))
        .await
        .expect("read timed out")
        .expect("read");
    assert_eq!(&buf, b"hello mkcp");
}

/// A multi-megabyte stream followed by many small messages: every byte comes
/// back exactly, in order, through the ARQ windows and the front-end channels.
#[tokio::test]
async fn bulk_and_many_messages_stay_exact() {
    const BULK: usize = 2 * 1024 * 1024;
    const MESSAGES: usize = 200;
    const MESSAGE: usize = 100;

    // `idle_timeout` is a dead-peer detector, not the property under test:
    // under a parallel test load a 400 ms gap without inbound packets happens
    // and closes a healthy session (BrokenPipe on the bulk write, T589).
    // The idle close itself is covered by the dedicated 200 ms tests
    // (`wrong_conversation_times_out`, `wrong_key_times_out`,
    // `silent_peer_times_out`); a delayed-but-live peer must not be one.
    let mut server_config = test_config(41);
    server_config.idle_timeout = Duration::from_secs(30);
    let server = spawn_echo(server_config).await;
    let mut config = test_config(41);
    config.idle_timeout = Duration::from_secs(30);
    config.snd_wnd = 64;
    config.rcv_wnd = 256;
    let client = MkcpStream::connect_addr(server, config)
        .await
        .expect("connect");
    let (mut reader, mut writer) = tokio::io::split(client);

    let writer_task = tokio::spawn(async move {
        let payload: Vec<u8> = (0..BULK).map(|index| (index % 251) as u8).collect();
        writer.write_all(&payload).await.expect("bulk write");
        for round in 0..MESSAGES {
            writer
                .write_all(&[round as u8; MESSAGE])
                .await
                .expect("message write");
        }
        writer
    });

    let mut echoed = vec![0u8; BULK + MESSAGES * MESSAGE];
    timeout(Duration::from_secs(120), reader.read_exact(&mut echoed))
        .await
        .expect("bulk echo timed out")
        .expect("bulk echo");
    let _writer = writer_task.await.expect("writer task");

    let expected: Vec<u8> = (0..BULK).map(|index| (index % 251) as u8).collect();
    assert_eq!(&echoed[..BULK], &expected[..], "bulk payload differs");
    for round in 0..MESSAGES {
        let start = BULK + round * MESSAGE;
        assert_eq!(
            &echoed[start..start + MESSAGE],
            &[round as u8; MESSAGE][..],
            "message {round} differs"
        );
    }
}

#[tokio::test]
async fn idle_session_driver_does_not_tick_at_the_active_rate() {
    // T226: an established session with nothing in flight must not wake
    // its driver at the 10 ms active-path tick. The driver still checks
    // keepalive/idle deadlines (here: 15 s / 30 s), capped at one wakeup
    // per second — so a 2 s quiet window sees a handful of rounds, not
    // the ~200 of a fixed 10 ms interval.
    let mut config = test_config(24);
    config.idle_timeout = Duration::from_secs(30);
    let server = spawn_echo(config.clone()).await;
    let mut client = MkcpStream::connect_addr(server, config)
        .await
        .expect("connect");
    client.write_all(b"hello").await.expect("write");
    let mut buf = [0u8; 5];
    timeout(Duration::from_secs(5), client.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .expect("read");
    // Let the ACKs land and the session go fully quiet.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = client.rounds();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let rounds = client.rounds() - before;
    assert!(
        rounds <= 20,
        "idle driver woke {rounds} times in 2 s (fixed 10 ms tick would be ~200)"
    );
    // And the session is still alive and answers afterwards.
    client.write_all(b"again").await.expect("write after idle");
    timeout(Duration::from_secs(5), client.read_exact(&mut buf))
        .await
        .expect("echo after idle timed out")
        .expect("read after idle");
    assert_eq!(&buf, b"again");
}

#[tokio::test]
async fn retransmits_after_packet_loss() {
    let server = spawn_echo(test_config(8)).await;
    // Drop the first data packet in both directions; KCP must retransmit.
    let relay = spawn_lossy_relay(server, 1, 1).await;
    let mut config = test_config(8);
    // Two retransmission rounds (data, then the echo) need more than the
    // default idle timeout of the other tests.
    config.idle_timeout = Duration::from_secs(2);
    let mut client = MkcpStream::connect_addr(relay, config)
        .await
        .expect("connect");
    client
        .write_all(b"lost but delivered")
        .await
        .expect("write");
    let mut buf = [0u8; 18];
    timeout(Duration::from_secs(5), client.read_exact(&mut buf))
        .await
        .expect("retransmission timed out")
        .expect("read");
    assert_eq!(&buf, b"lost but delivered");
}

#[tokio::test]
async fn writes_stall_without_acknowledgements() {
    // A bound socket that never answers: no ACKs, so the KCP send queues stay
    // full and the bounded front-end channel must stop accepting writes.
    let sink = UdpSocket::bind("127.0.0.1:0").await.expect("bind sink");
    let addr = sink.local_addr().expect("sink addr");
    let mut config = test_config(9);
    config.mtu = 512;
    config.snd_queue_limit = 4;
    config.snd_channel = 2;
    config.idle_timeout = Duration::from_secs(30);
    let mut client = MkcpStream::connect_addr(addr, config)
        .await
        .expect("connect");

    let chunk = vec![0xAB; 400];
    let result = timeout(Duration::from_millis(500), async {
        loop {
            client.write_all(&chunk).await.expect("write");
        }
    })
    .await;
    assert!(
        result.is_err(),
        "writes must stall once the KCP queues are full"
    );
    drop(sink);
}

#[tokio::test]
async fn wrong_conversation_times_out() {
    let server = spawn_echo(test_config(2)).await;
    let mut config = test_config(1);
    config.idle_timeout = Duration::from_millis(200);
    let mut client = MkcpStream::connect_addr(server, config)
        .await
        .expect("connect");
    client.write_all(b"x").await.expect("write");
    let mut buf = [0u8; 1];
    let error = timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .expect("read hung")
        .expect_err("must time out");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn wrong_key_times_out() {
    let server = spawn_echo(test_config(3)).await;
    let mut config = test_config(3);
    config.key = Some([8u8; 16]);
    config.idle_timeout = Duration::from_millis(200);
    let mut client = MkcpStream::connect_addr(server, config)
        .await
        .expect("connect");
    client.write_all(b"x").await.expect("write");
    let mut buf = [0u8; 1];
    let error = timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .expect("read hung")
        .expect_err("must time out");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn silent_peer_times_out() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.expect("bind sink");
    let addr = sink.local_addr().expect("sink addr");
    let mut config = test_config(4);
    config.idle_timeout = Duration::from_millis(200);
    let mut client = MkcpStream::connect_addr(addr, config)
        .await
        .expect("connect");
    client.write_all(b"x").await.expect("write");
    let mut buf = [0u8; 1];
    let error = timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .expect("read hung")
        .expect_err("must time out");
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    drop(sink);
}

#[test]
fn huge_rtt_samples_do_not_overflow() {
    let mut kcp = Kcp::new(kcp_params(21));
    kcp.update_ack(50);
    // rtt = i32::MAX: `3 * rttval + delta` no longer fits i32.
    kcp.update_ack(i32::MAX - 0x10);
    // A small rtt afterwards exercises `4 * rttval` on the huge value.
    kcp.update_ack(100);
    // Negative samples are clamped, not subtracted.
    kcp.update_ack(-1);
}

#[test]
fn empty_ack_does_not_poison_rtt() {
    let mut kcp = Kcp::new(kcp_params(22));
    kcp.update(1_000_000);
    let before = kcp.rx_rto;
    // Xray's AckList.Flush emits ACKs with no numbers and ts 0; they must not
    // become an RTT sample of one million milliseconds.
    let ack = AckSegment {
        conv: 22,
        option: 0,
        wnd: 776,
        rnext: 0,
        ts: 0,
        numbers: vec![],
    };
    let mut packet = Vec::new();
    ack.encode(&mut packet);
    kcp.input(&packet).expect("input");
    assert_eq!(kcp.rx_rto, before);
}

#[test]
fn ack_segment_caps_the_number_list() {
    let ack = AckSegment {
        conv: 1,
        option: 0,
        wnd: 0,
        rnext: 0,
        ts: 0,
        numbers: (0..300).collect(),
    };
    let mut encoded = Vec::new();
    ack.encode(&mut encoded);
    // The u8 count field caps the list at 255 and wire_len agrees.
    assert_eq!(encoded[16], 255);
    assert_eq!(encoded.len(), ack.wire_len());
    assert_eq!(encoded.len(), ACK_OVERHEAD + 4 * 255);
}

#[test]
fn flush_splits_ack_lists_into_bounded_segments() {
    let mut kcp = Kcp::new(kcp_params(31));
    kcp.update(0);
    kcp.acklist = (0..300).map(|sn| (sn, 1u32)).collect();
    kcp.update(10);
    let mut numbers = 0usize;
    for packet in kcp.take_output() {
        let mut data = &packet[..];
        while !data.is_empty() {
            let (segment, rest) = decode_segment(data).expect("segment");
            if let WireSegment::Ack(ack) = segment {
                assert!(ack.numbers.len() <= ACK_NUMBER_LIMIT);
                numbers += ack.numbers.len();
            }
            data = rest;
        }
    }
    assert_eq!(numbers, 300);
}

#[test]
fn payload_is_split_at_mss() {
    let params = KcpParams {
        mtu: 200,
        ..kcp_params(13)
    };
    let mss = params.mtu - DATA_OVERHEAD;
    let mut kcp = Kcp::new(params);
    kcp.send(&vec![0u8; mss * 3 + 1]);
    assert_eq!(kcp.snd_queue.len(), 4);
    assert_eq!(kcp.snd_queue[0].data.len(), mss);
    assert_eq!(kcp.snd_queue[3].data.len(), 1);
}

#[test]
fn read_buffer_size_scales_the_read_channel() {
    let small = MkcpConfig::from_options(&MkcpOptions {
        read_buffer_size: 1,
        ..MkcpOptions::default()
    })
    .expect("small config");
    let large = MkcpConfig::from_options(&MkcpOptions {
        read_buffer_size: 4,
        ..MkcpOptions::default()
    })
    .expect("large config");
    assert!(large.rcv_channel > small.rcv_channel);
}

#[tokio::test]
async fn shutdown_is_bounded_with_silent_peer() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.expect("bind sink");
    let addr = sink.local_addr().expect("sink addr");
    let mut client = MkcpStream::connect_addr(addr, test_config(22))
        .await
        .expect("connect");
    client.write_all(b"pending").await.expect("write");
    timeout(Duration::from_secs(5), client.shutdown())
        .await
        .expect("shutdown must not wait for the idle timeout")
        .expect("shutdown");
    drop(sink);
}

#[tokio::test]
async fn shutdown_does_not_busy_loop() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.expect("bind sink");
    let addr = sink.local_addr().expect("sink addr");
    let mut client = MkcpStream::connect_addr(addr, test_config(23))
        .await
        .expect("connect");
    client.write_all(b"pending").await.expect("write");
    // Let the first segments reach the socket so the close has work to drain.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let before = client.rounds();
    timeout(Duration::from_secs(5), client.shutdown())
        .await
        .expect("shutdown must be bounded")
        .expect("shutdown");
    let rounds = client.rounds().saturating_sub(before);
    // The close window is min(idle_timeout, 3s) = 400ms in this config, i.e.
    // ~40 timer ticks. A closed write channel being polled forever would spin
    // millions of iterations; anything near the timer count is fine.
    assert!(rounds < 10_000, "closing loop spun {rounds} times");
    drop(sink);
}

// ---------------------------------------------------------------------------
// Lab: interop with the real Xray binary (ignored; needs /opt/happ/bin/core/xray)
// ---------------------------------------------------------------------------

const LAB_SEED: &str = "testseed";
const LAB_UUID: &str = "2f6f6c1e-3a4b-4c5d-8e9f-001122334455";

fn xray_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SVWIN_XRAY_BIN") {
        return Some(PathBuf::from(path));
    }
    let path = PathBuf::from("/opt/happ/bin/core/xray");
    path.is_file().then_some(path)
}

fn free_udp_port() -> u16 {
    let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("bind ephemeral UDP port");
    socket.local_addr().expect("local addr").port()
}

fn lab_endpoint(port: u16) -> Endpoint {
    Endpoint {
        host: "127.0.0.1".into(),
        port,
    }
}

/// A TCP echo backend behind Xray's freedom outbound.
async fn spawn_tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind echo backend");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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

/// A running Xray VLESS mKCP inbound with a freedom outbound.
struct XrayServer {
    dir: PathBuf,
    child: Child,
}

impl XrayServer {
    fn start(xray: &PathBuf, port: u16) -> Self {
        let dir =
            std::env::temp_dir().join(format!("svwin-mkcp-lab-{}-{}", std::process::id(), port));
        std::fs::create_dir_all(&dir).expect("lab directory");
        let config = serde_json::json!({
            "log": { "loglevel": "debug" },
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": LAB_UUID }],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "mkcp",
                    "kcpSettings": {
                        "mtu": 1350,
                        "tti": 50,
                        "uplinkCapacity": 5,
                        "downlinkCapacity": 20
                    },
                    "finalmask": { "udp": [
                        { "type": "mkcp-legacy", "settings": { "value": LAB_SEED } },
                        { "type": "mkcp-legacy", "settings": { "header": "srtp" } }
                    ]}
                }
            }],
            "outbounds": [{
                "protocol": "freedom",
                // Xray blocks private targets for VLESS inbounds by default;
                // the echo backend of the lab is on loopback.
                "settings": {
                    "finalRules": [{ "action": "allow", "ip": ["geoip:private"] }]
                }
            }]
        });
        let path = dir.join("server.json");
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&config).expect("config JSON"),
        )
        .expect("write config");
        let log = std::fs::File::create(dir.join("xray.log")).expect("xray log");
        let child = Command::new(xray)
            .arg("run")
            .arg("-c")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("spawn xray");
        Self { dir, child }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("xray.log")).unwrap_or_default()
    }

    fn assert_alive(&mut self) {
        if let Ok(Some(status)) = self.child.try_wait() {
            panic!("xray exited with {status}: {}", self.log());
        }
    }
}

impl Drop for XrayServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Our `MkcpOutbound` + VLESS against a real Xray VLESS mKCP inbound, with an
/// echo backend reached through Xray's freedom outbound.
#[ignore = "requires the Xray binary; run with --ignored"]
#[tokio::test]
async fn xray_mkcp_interop() {
    let xray = xray_binary()
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    let echo = spawn_tcp_echo().await;
    let port = free_udp_port();
    let mut server = XrayServer::start(&xray, port);
    // The UDP listener has no handshake: give Xray time to bind.
    tokio::time::sleep(Duration::from_millis(700)).await;
    server.assert_alive();

    let uuid = uuid::Uuid::parse_str(LAB_UUID).expect("uuid");
    let outbound = VlessOutbound::new_with_endpoint(
        lab_endpoint(port),
        uuid,
        None,
        None,
        Arc::new(NoopProtector),
    )
    .with_transport(TransportKind::Mkcp(MkcpOptions {
        header: MkcpHeader::Srtp,
        seed: Some(SecretString::new(LAB_SEED)),
        mtu: 1350,
        tti: 50,
        ..MkcpOptions::default()
    }));

    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo.port(),
    };
    let mut stream = timeout(
        Duration::from_secs(10),
        outbound.connect_to(&lab_endpoint(port), target),
    )
    .await
    .expect("connect timed out")
    .expect("connect to xray");

    stream.write_all(b"mkcp interop").await.expect("write");
    let mut buf = [0u8; 12];
    timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .expect("read timed out")
        .expect("read echo");
    assert_eq!(&buf, b"mkcp interop");

    // A payload spanning many segments exercises fragmentation, ACK
    // batching and both flow-control windows.
    let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    stream.write_all(&payload).await.expect("write large");
    let mut echoed = vec![0u8; payload.len()];
    timeout(Duration::from_secs(20), stream.read_exact(&mut echoed))
        .await
        .expect("large read timed out")
        .expect("read large echo");
    assert_eq!(echoed, payload);

    // Xray pings every few seconds; the session must survive and still work.
    tokio::time::sleep(Duration::from_millis(3500)).await;
    stream
        .write_all(b"after ping")
        .await
        .expect("write after ping");
    let mut buf = [0u8; 10];
    timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .expect("read after ping timed out")
        .expect("read after ping");
    assert_eq!(&buf, b"after ping");
    server.assert_alive();
}
