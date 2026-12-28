//! Mail identity and transport contracts.
//!
//! Names follow the generic specification's ``reg:mail:identity-names`` and
//! ``req:mail:name-alignment`` without command-word or lexical length exclusions.
//!
//! On Windows the names, the journal with its storage, delivery, refusal receipts,
//! the loop's configuration and worker births are available as library operations,
//! whose documentation names the steps that refuse. ``service`` runs there too, with
//! ``notify`` in a form without a watch, but its directory admits no participant.
//! ``command``, ``provision`` and ``worker_provision`` refuse by name, because the
//! platform layer has no role for the service. The modules behind ``cfg(unix)`` rest on
//! Unix file custody or identities.

mod names;

pub use names::{
    Address, AddressDomain, HostAddressDomain, NameError, Outgoing, Submission, valid_identity_name,
};

// File access, journal storage and access checks.
#[cfg(unix)]
pub mod acl;
#[cfg(windows)]
#[path = "acl_windows.rs"]
pub mod acl;
mod activity;
pub mod configuration;
pub mod instant;
mod io;
pub mod journal;
mod preparation_index;
mod retry;
mod store;

// Delivery into mailboxes and refusal receipts.
pub mod publication;
mod refusal;

// Change notification.
#[cfg(unix)]
mod notify;
#[cfg(windows)]
#[path = "notify_windows.rs"]
mod notify;

// Participant directory and birth receipts.
pub mod birth;
#[cfg(unix)]
pub mod configuration_store;
#[cfg(windows)]
#[path = "configuration_store_windows.rs"]
pub mod configuration_store;
mod directory;

// Delivery service.
mod service;

// Commands, provisioning and worker mailbox lifetimes.
#[cfg(unix)]
pub mod command;
#[cfg(windows)]
#[path = "command_windows.rs"]
pub mod command;
#[cfg(unix)]
mod entry_anchors;
#[cfg(unix)]
pub mod provision;
#[cfg(windows)]
#[path = "provision_windows.rs"]
pub mod provision;
#[cfg(unix)]
mod worker_anchors;
#[cfg(unix)]
pub mod worker_provision;
#[cfg(windows)]
#[path = "worker_provision_windows.rs"]
pub mod worker_provision;

// Reply and steering bindings.
#[cfg(unix)]
pub mod reply_entry;
#[cfg(unix)]
pub mod steering;

// Node mail serves Linux compute nodes only.
#[cfg(unix)]
mod node_lease;
#[cfg(unix)]
pub mod node_names;
#[cfg(unix)]
pub mod node_observation;
#[cfg(unix)]
pub mod node_provision;
#[cfg(unix)]
mod node_reason;
#[cfg(unix)]
pub mod node_registration;
#[cfg(unix)]
pub mod node_resolver;
#[cfg(unix)]
pub mod node_sending;

// Migration rewrites a mail layout that only Linux hosts ever held.
#[cfg(unix)]
pub mod migration;
#[cfg(unix)]
pub mod migration_control;
#[cfg(unix)]
pub mod migration_cutover;
#[cfg(unix)]
pub mod migration_history;
#[cfg(unix)]
pub mod migration_hold;
#[cfg(unix)]
pub mod migration_inventory;
#[cfg(unix)]
mod migration_metadata;
#[cfg(unix)]
pub mod migration_relocation;
#[cfg(unix)]
pub mod migration_tree;
