//! Ядро SvWin: конфигурация, состояние, оркестрация туннеля.

pub mod bandit;
#[cfg(test)]
mod dns_parity;
pub mod hwid;
pub mod mux;
pub mod outbound;
pub mod ping;
pub mod relay;
pub mod router;
pub mod routing;
pub mod runtime;
pub mod sniff;
pub mod speed;
pub mod stage;
pub mod startup;
pub mod subscription;
#[cfg(test)]
pub(crate) mod test_util;
pub mod transport;
pub(crate) mod waker;
