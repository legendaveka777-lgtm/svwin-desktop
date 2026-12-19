//! Host tests of [`GsoDevice`] over a `SOCK_DGRAM` socketpair.
//!
//! A real TUN with `IFF_VNET_HDR` prefixes every datagram with a 10-byte
//! virtio-net header; a datagram socketpair preserves the same message
//! boundaries, so it stands in for the descriptor. The kernel-driven GSO read
//! path (locally generated `UDP_SEGMENT` traffic) is covered by the ignored
//! `tun_gso_real` test, which needs root.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use svwin_transport::gso::{
    self, GsoDevice, TxBatch, VIRTIO_NET_HDR_GSO_TCPV4, VNET_HDR_LEN, VirtioNetHdr,
};
use svwin_transport::tun::{RawTunFd, RawTunIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const MTU: usize = 1500;

fn socketpair() -> (OwnedFd, OwnedFd) {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` has room for two descriptors and the call fills both.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair: {}", std::io::Error::last_os_error());
    // SAFETY: fresh descriptors owned by this test.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn device(fd: OwnedFd) -> GsoDevice<RawTunIo> {
    let raw = RawTunFd::from_owned(fd);
    let io = RawTunIo::new(raw).expect("register");
    GsoDevice::new(io, MTU)
}

fn write_raw(fd: &OwnedFd, data: &[u8]) {
    // SAFETY: `fd` is live and `data` is readable for the call.
    let n = unsafe { libc::write(fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
    assert_eq!(
        n,
        data.len() as isize,
        "write: {}",
        std::io::Error::last_os_error()
    );
}

fn read_raw(fd: &OwnedFd, buf: &mut [u8]) -> usize {
    // SAFETY: `fd` is live and `buf` is writable for the call.
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    assert!(n > 0, "read: {}", std::io::Error::last_os_error());
    n as usize
}

fn checksum(data: &[u8], mut sum: u32) -> u16 {
    let mut rest = data;
    while let [a, b, tail @ ..] = rest {
        sum += u32::from(u16::from_be_bytes([*a, *b]));
        rest = tail;
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_v4(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u32 {
    let mut sum = u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    sum + u32::from(proto) + u32::from(len)
}

/// IPv4 + TCP packet with a valid checksum.
fn tcp_packet(seq: u32, payload_len: usize, last: bool) -> Vec<u8> {
    let total = 40 + payload_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&1u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let ip = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p[20..22].copy_from_slice(&443u16.to_be_bytes());
    p[22..24].copy_from_slice(&50000u16.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&7u32.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x10 | if last { 0x08 } else { 0 };
    p[34..36].copy_from_slice(&65535u16.to_be_bytes());
    for (i, byte) in p[40..].iter_mut().enumerate() {
        *byte = (i & 0xff) as u8;
    }
    let psum = pseudo_v4([10, 0, 0, 1], [10, 0, 0, 2], 6, (20 + payload_len) as u16);
    let csum = checksum(&p[20..], psum);
    p[36..38].copy_from_slice(&csum.to_be_bytes());
    p
}

fn icmp_packet() -> Vec<u8> {
    let total = 20 + 8;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let ip = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p[20] = 8; // echo request
    let icmp = checksum(&p[20..], 0);
    p[22..24].copy_from_slice(&icmp.to_be_bytes());
    p
}

#[tokio::test]
async fn gso_read_is_split_into_single_packets() {
    let (dev_fd, peer) = socketpair();
    let mut device = device(dev_fd);
    // Build a valid two-segment GSO buffer with the coalescer and feed it to
    // the device as the kernel would after a GRO read.
    let mut batch = TxBatch::default();
    assert!(batch.push(&tcp_packet(1000, 1400, false)));
    assert!(batch.push(&tcp_packet(2400, 1400, true)));
    let wire = batch.take().expect("gso buffer");
    write_raw(&peer, &wire);

    let mut buf = vec![0u8; MTU];
    let mut first = timeout(Duration::from_secs(5), device.read(&mut buf))
        .await
        .expect("first read timed out")
        .expect("first read");
    assert_eq!(first, 1440);
    let first_packet = buf[..first].to_vec();
    first = timeout(Duration::from_secs(5), device.read(&mut buf))
        .await
        .expect("second read timed out")
        .expect("second read");
    assert_eq!(first, 1440);
    let second_packet = buf[..first].to_vec();
    for (packet, seq) in [(&first_packet, 1000u32), (&second_packet, 2400u32)] {
        assert_eq!(packet[0], 0x45);
        let got = u32::from_be_bytes([packet[24], packet[25], packet[26], packet[27]]);
        assert_eq!(got, seq);
        let psum = pseudo_v4([10, 0, 0, 1], [10, 0, 0, 2], 6, 1420);
        assert_eq!(checksum(&packet[20..], psum), 0, "TCP checksum");
        assert_eq!(checksum(&packet[..20], 0), 0, "IPv4 checksum");
    }
    // Both packets were produced by one descriptor read.
    assert_eq!(device.stats().rx_reads, 1);
    assert!(device.stats().rx_packets >= 2);
}

#[tokio::test]
async fn writes_are_coalesced_and_flushed_as_one_gso_datagram() {
    let (dev_fd, peer) = socketpair();
    let mut device = device(dev_fd);
    let packets: Vec<Vec<u8>> = (0..46)
        .map(|i| tcp_packet((i * 1400) as u32, 1400, i == 45))
        .collect();
    for packet in &packets {
        device.write_all(packet).await.expect("write");
    }
    device.flush().await.expect("flush");

    let mut wire = vec![0u8; 70_000];
    let n = read_raw(&peer, &mut wire);
    let wire = &wire[..n];
    let hdr = VirtioNetHdr::parse(wire).expect("virtio header");
    assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
    assert_eq!(hdr.gso_size, 1400);
    assert_eq!(hdr.hdr_len, 40);
    assert_eq!(hdr.csum_start, 20);
    assert_eq!(hdr.csum_offset, 16);
    assert_eq!(n, VNET_HDR_LEN + 40 + 46 * 1400);

    // The kernel view: the super-packet splits back into 46 valid packets.
    let mut out = Vec::new();
    let mut ranges = Vec::new();
    gso::split_read(wire, MTU, &mut out, &mut ranges).expect("split");
    assert_eq!(ranges.len(), 46);
    let stats = device.stats();
    assert_eq!(stats.tx_writes, 1);
    assert_eq!(stats.tx_packets, 46);
}

#[tokio::test]
async fn non_coalescable_packets_get_a_zero_header_and_one_write() {
    let (dev_fd, peer) = socketpair();
    let mut device = device(dev_fd);
    let packet = icmp_packet();
    device.write_all(&packet).await.expect("write");
    device.flush().await.expect("flush");

    let mut wire = vec![0u8; 4096];
    let n = read_raw(&peer, &mut wire);
    assert_eq!(n, VNET_HDR_LEN + packet.len());
    let hdr = VirtioNetHdr::parse(&wire[..VNET_HDR_LEN]).expect("header");
    assert_eq!(hdr.gso_type, 0);
    assert_eq!(hdr.flags, 0);
    assert_eq!(&wire[VNET_HDR_LEN..n], &packet[..]);
}
