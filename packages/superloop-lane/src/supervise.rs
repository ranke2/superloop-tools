//! Supervision of a loop's host services: the vendor proxy and the capability door.
//!
//! On Linux the owner's user units run them. On Windows a foreground process takes
//! their place and holds each service in a process unit of its own.

mod windows;
#[cfg(test)]
mod windows_tests;

pub use windows::{
    Condition, Process, Service, ServicePhase, ServiceState, Services, Status, probe_lock,
    record_path, run, start, status, stop, take_lock,
};
pub(crate) use windows::{check_record, read_record};
