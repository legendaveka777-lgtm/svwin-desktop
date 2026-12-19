//! Транспорт: TUN, userspace netstack, DNS, маршрутизация.
//!
//! Host-testable foundations: the packet buffer pool ([`buffer`]), the TUN
//! descriptor primitives ([`tun`]), the TLS client transport ([`tls`]) and the
//! smoltcp data plane ([`stack`]).

pub mod buffer;
pub mod dns;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub mod dp2;
pub mod fragment;
pub mod gso;
pub mod memory;
pub mod pacing;
pub mod protect;
pub mod reality;
pub mod regime;
mod session;
pub mod shard;
pub mod sockopts;
pub mod stack;
pub mod ticket_key;
pub mod timers;
pub mod tls;
pub mod tls_splice;
pub mod tun;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub mod uring;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub mod uring_socket;
pub mod wireguard;
pub mod zc_tx;
