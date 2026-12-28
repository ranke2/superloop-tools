#![doc = include_str!("../README.md")]

pub mod command_checks;
pub mod evidence;
pub mod hook;
pub mod hook_entry;
pub mod journal;
pub mod model;
#[cfg(target_os = "linux")]
mod proc;
pub mod request;
pub mod requests;
pub mod review;
pub mod role;
pub mod rubric;
#[cfg(target_os = "linux")]
pub mod topology;

#[cfg(not(any(unix, windows)))]
compile_error!("owner rubric loading requires a no-follow open with a known symlink error");

// Role checks also depend on anchored descriptor paths and atomic registry replacement.
#[cfg(all(unix, not(target_os = "linux")))]
compile_error!("permission-triage requires verified /proc/self/fd, O_PATH and renameat2 support");

pub use command_checks::{
    FastLane, HAS_MODEL_RUN_PATH, HYGIENE_RULES, HygieneRule, READ_ONLY_TABLE, ReadOnlyEntry,
    classify, matching_read_only_entry,
};
pub use request::{BashInput, DecodeResult, PermissionRequest, decode_request};
pub use role::{
    CallerRole, Registry, RegistryEntry, RegistryError, ResolvedLoop, load_registry,
    parse_registry, resolve_role,
};
pub use rubric::{Prompt, RubricError, Rubrics, load_rubrics};
#[cfg(target_os = "linux")]
pub use topology::{
    MAX_TOPOLOGY_CEILING_MS, ProbeReport, ProbeStatus, SUPPORTED_HARNESS_VERSION, TOPOLOGY_COMMAND,
    TOPOLOGY_INSTRUCTION, TopologyError, run_topology_probe,
};
pub use {
    hook::{
        EscalationRecord, EscalationSink, HookInputError, HookOutcome, HookResponse,
        HookResponseBoundary, HookTiming, InvocationOutput, MAX_HOOK_INPUT_BYTES, MAX_REASON_BYTES,
        MODE_VARIABLE, Mode, ModelStage, PermissionDecision, ReductionError, adapt_hook,
        execute_invocation, execute_non_hook_invocation, last_resort_deny, nested_hook_response,
        reduced_action,
    },
    journal::{
        DispositionDetail, DispositionOutcome, Journal, JournalError, MAX_JOURNAL_RECORD_BYTES,
        read_journal_bytes, request_digest,
    },
    model::{Classification, ModelError, ModelResult, run_model},
    review::{
        COMMAND_CREDENTIAL_WARNING, Review, ReviewError, ReviewEscalation, ReviewGroup,
        load_review, review_from_bytes,
    },
};

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "tests/request.rs"]
mod request_tests;
