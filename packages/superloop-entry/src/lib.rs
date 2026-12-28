#![doc = include_str!("../README.md")]
//!
//! Rules, protocol and comparisons are pure modules that build and are tested
//! on every host. Every system call lives under `windows`.

pub mod area;
pub mod command_line;
pub mod configuration;
pub mod entry_mark;
pub mod exposure;
pub mod invocation;
pub mod measurement;
pub mod refusal;
pub mod strength;
pub mod token_facts;
#[cfg(windows)]
pub mod windows;
pub mod wire;

/// Name of the main program, its service and its folders.
pub const PROGRAM: &str = "superloop-entry";
/// Name of the measuring program and the stem of everything it creates.
pub const MEASURE_PROGRAM: &str = "superloop-entry-measure";
