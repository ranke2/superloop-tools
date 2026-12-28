#![doc = include_str!("../README.md")]

#[cfg(unix)]
pub mod alloc;
#[cfg(unix)]
pub mod app;
pub mod cli;
pub mod clock;
#[cfg(unix)]
pub mod entry;
pub mod error;
#[cfg(unix)]
pub mod layout;
pub mod table;
pub mod watch;
#[cfg(windows)]
pub mod windows;

#[cfg(unix)]
pub use alloc::{Account, AllocationRequest, Reservation, Subordinate, allocate};
#[cfg(unix)]
pub use app::{Environment, execute, run_worker_entry};
pub use cli::{Action, Invocation, parse_invocation};
pub use clock::utc_stamp;
#[cfg(unix)]
pub use entry::{EntryRequest, MonitorRequest, WorkerCredentials, WorkerEntryPlan};
pub use error::WorkerError;
#[cfg(unix)]
pub use layout::{
    Group, LaunchEnv, LayoutRow, Node, Owner, Placement, Stage, install_command, layout_plan,
};
pub use watch::{Child, Outcome, Snapshot, evaluate};
#[cfg(windows)]
pub use windows::run_worker_entry;

#[cfg(all(test, unix))]
mod tests;
