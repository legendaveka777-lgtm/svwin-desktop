//! Criterion-харнесс SvWin: база для всех микробенчмарков проекта.
//!
//! Бенчмарки живут в `benches/`, этот crate нужен только чтобы дать им
//! общие зависимости и точку подключения к workspace.

pub use svwin_identity as identity;

pub mod tail;
pub mod vless_encryption;
