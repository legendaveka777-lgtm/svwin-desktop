//! Микробенчмарк горячего пути userspace-стека.
//!
//! Гоняет UDP-пакеты через `NetStack` на in-memory устройстве: чтение из
//! устройства и копирование в очередь стека, smoltcp, `service_udp`, а затем
//! ответные датаграммы обратно через `UdpSender` и TX-путь устройства.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use criterion::{Criterion, criterion_group, criterion_main};
use svwin_transport::stack::{NetStack, StackConfig, UdpMeta};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

/// Packets pushed through the stack per iteration.
const PACKETS: usize = 32;
/// UDP payload of each packet.
const PAYLOAD: usize = 512;

/// In-memory packet device: one read = one complete IP packet.
struct BenchDevice {
    incoming: mpsc::Receiver<Bytes>,
    outgoing: mpsc::UnboundedSender<Bytes>,
}

impl AsyncRead for BenchDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.incoming.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if packet.len() > buf.remaining() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "packet larger than read buffer",
                    )));
                }
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for BenchDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.outgoing
            .send(Bytes::copy_from_slice(buf))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// One IPv4/UDP packet from `10.0.0.99:5555` to the stack `10.0.0.2:53`.
fn udp_packet() -> Bytes {
    let src = [10, 0, 0, 99];
    let dst = [10, 0, 0, 2];
    let total = 20 + 8 + PAYLOAD;
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17; // UDP
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    let checksum = ip_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&5555u16.to_be_bytes());
    packet[22..24].copy_from_slice(&53u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + PAYLOAD) as u16).to_be_bytes());
    // UDP checksum 0 means "not computed", which is valid for IPv4.
    packet[28..].fill(0x42);
    Bytes::from(packet)
}

fn ip_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn bench_stack_udp_roundtrip(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let (handle, mut udp_rx, in_tx, mut out_rx) = runtime.block_on(async {
        let (in_tx, incoming) = mpsc::channel(2048);
        let (outgoing, out_rx) = mpsc::unbounded_channel::<Bytes>();
        let stack = NetStack::spawn(BenchDevice { incoming, outgoing }, StackConfig::default());
        let udp_rx = stack.udp_incoming().expect("udp queue");
        (stack, udp_rx, in_tx, out_rx)
    });
    let packet = udp_packet();
    c.bench_function("stack_udp_roundtrip_32x512", |b| {
        b.iter(|| {
            runtime.block_on(async {
                for _ in 0..PACKETS {
                    in_tx.send(packet.clone()).await.expect("send to stack");
                }
                for _ in 0..PACKETS {
                    let (meta, payload) = udp_rx.recv().await.expect("stack udp");
                    // The reply swaps the endpoints: stack -> client.
                    handle
                        .udp_send(
                            UdpMeta {
                                src: meta.dst,
                                dst: meta.src,
                            },
                            payload,
                        )
                        .await
                        .expect("udp reply");
                }
                for _ in 0..PACKETS {
                    out_rx.recv().await.expect("device tx");
                }
            })
        })
    });
    drop(handle);
}

criterion_group!(benches, bench_stack_udp_roundtrip);
criterion_main!(benches);
