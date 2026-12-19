//! SvWin desktop client.
//!
//! The crate turns the shared SvWin core into a desktop daemon:
//!
//! - [`config`] loads a share link, a subscription URL or a JSON document into
//!   the core configuration model and orders the servers;
//! - [`socks5`] is a local SOCKS5 server (TCP CONNECT and UDP ASSOCIATE) that
//!   relays every flow through the same [`svwin_core::router::Router`] the
//!   Android tunnel uses;
//! - [`supervisor`] adds health tracking and failover over the server list;
//! - [`tun`] is the optional Linux TUN mode: it creates the interface, moves
//!   the default route and DNS into it and restores the system on exit;
//! - [`settings`] remembers the HWID mode, the last subscription and the
//!   split-tunnel application list in `~/.config/svwin-desktop/settings.json`;
//! - [`ping`] calibrates servers by latency (TCP and real probe, 16 parallel,
//!   five-minute cache) and returns [`ping::ServerPing`] for the GUI;
//! - [`perapp`] implements the per-application TUN split (cgroup v2 + nftables
//!   `meta cgroup`, `/proc` application discovery);
//! - [`control`] is the live UNIX-socket protocol of the per-app mode
//!   (`status`, `add_pid`, `remove_pid`, `set_apps`);
//! - [`launch`] starts the privileged TUN helper in one click through
//!   `sudo -n` and stops it gracefully with `SIGTERM`.
//!
//! No protocol is reimplemented here: outbounds, routing, DNS interception and
//! the data plane all come from `svwin-core` and `svwin-transport`.

pub mod bench;
pub mod cli;
pub mod config;
#[cfg(unix)]
pub mod control;
#[cfg(feature = "gui")]
pub mod gui;
pub mod http_proxy;
pub mod launch;
pub mod mark;
pub mod perapp;
pub mod ping;
pub mod refresh;
pub mod route_watch;
pub mod settings;
pub mod socks5;
pub mod subcache;
pub mod supervisor;
pub mod tun;
