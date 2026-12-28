#![doc = include_str!("../README.md")]
pub mod heartbeat;
pub mod heartbeat_toggle;
pub mod host;
pub mod letters;
pub mod orchestrator;
pub mod orchestrator_toggle;
pub mod pre_tool;
pub mod project_root;
mod sha256;

/// Session harness with its own toggle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Harness {
    Claude,
    Antigravity,
}

impl Harness {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Antigravity => "antigravity",
        }
    }

    #[must_use]
    pub fn state_dir(self, home: &std::path::Path) -> std::path::PathBuf {
        let root = home.join(".local/state/superloop-tools/hook");
        match self {
            Self::Claude => root,
            Self::Antigravity => root.join("antigravity"),
        }
    }
}

/// Toggle failure. Its text is the whole diagnostic a caller may print.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToggleError {
    /// Redacted failure of configuration, state access or formatting.
    State,
    /// Named refusal of a host rule.
    Host(host::HostRefusal),
}

impl From<host::HostRefusal> for ToggleError {
    fn from(refusal: host::HostRefusal) -> Self {
        Self::Host(refusal)
    }
}

impl std::fmt::Display for ToggleError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::State => "cannot access the selected session state",
            Self::Host(refusal) => refusal.word(),
        })
    }
}
