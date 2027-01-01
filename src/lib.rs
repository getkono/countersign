//! Internals of the `countersign` binary, split out so tests can reach them. No API promise.

#[cfg(unix)]
mod agent;
pub mod audit;
pub mod code;
pub mod config;
pub mod git;
pub mod history;
pub mod index;
pub mod key;
pub mod list;
pub mod notes;
pub mod parallel;
pub mod preview;
pub mod record;
pub mod signers;
pub mod text;
pub mod trust;
pub mod tui;
pub mod version;
pub mod watch;
