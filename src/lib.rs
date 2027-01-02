//! Internals of the `countersign` binary, split out so tests can reach them. No API promise.
//!
//! What is recorded, signed and checked is in `countersign-core`.

pub mod code;
pub mod index;
pub mod list;
pub mod preview;
pub mod text;
pub mod tui;
pub mod version;
