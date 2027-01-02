//! What `countersign` records, signs and checks, apart from how it is shown. No API promise.

#[cfg(unix)]
mod agent;
pub mod audit;
pub mod config;
pub mod git;
pub mod history;
pub mod kept;
pub mod key;
pub mod notes;
pub mod parallel;
pub mod record;
pub mod signers;
pub mod trust;
pub mod visible;
pub mod watch;
