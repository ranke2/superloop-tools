//! Root selection on Windows.
//!
//! The application's folder depends on how it was installed and cannot be
//! derived, so it has no default. The process registry and the projects lie under
//! the user's profile folder; `HOME` is not read.

use crate::files_windows::requires;
use crate::{Action, Cli, Paths};
use std::env;
use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf, absolute};
use superloop_cli_common::platform::validate_component;

impl Action {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SyncGroups { .. } => "sync-groups",
            Self::MergeSessions { .. } => "merge-sessions",
        }
    }
}

impl Cli {
    /// Select every root as an absolute path, or name the option that is missing.
    pub fn resolve(&self) -> io::Result<Paths> {
        self.resolve_with(&|name| env::var_os(name), env::home_dir().as_deref())
    }

    /// Select from the given variables and profile folder; tests supply their own.
    fn resolve_with(
        &self,
        variable: &impl Fn(&str) -> Option<OsString>,
        profile: Option<&Path>,
    ) -> io::Result<Paths> {
        if self.proc_root.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "host-unsupported: --proc-root requires procfs",
            ));
        }
        let leveldb = self.root(
            self.leveldb_dir.as_deref(),
            "application/Local Storage/leveldb",
            variable("CCD_LEVELDB_DIR"),
            || Err(requires("--leveldb-dir or CCD_LEVELDB_DIR")),
        )?;
        Ok(Paths {
            lock: leveldb.join("LOCK"),
            leveldb,
            sessions: self.root(
                self.sessions_root.as_deref(),
                "application/claude-code-sessions",
                variable("CCD_SESSIONS_ROOT"),
                || Err(requires("--sessions-root or CCD_SESSIONS_ROOT")),
            )?,
            registry: self.root(
                self.sessions_registry.as_deref(),
                "registry",
                variable("CCD_SESSIONS_REGISTRY"),
                || below_profile(profile, ".claude/sessions"),
            )?,
            projects: self.root(self.projects_root.as_deref(), "projects", None, || {
                below_profile(profile, ".claude/projects")
            })?,
        })
    }

    /// Take the option, then the fixture folder, then the variable, then the default.
    fn root(
        &self,
        given: Option<&Path>,
        fixture: &str,
        inherited: Option<OsString>,
        default: impl FnOnce() -> io::Result<PathBuf>,
    ) -> io::Result<PathBuf> {
        if let Some(given) = given {
            return plain_absolute(given);
        }
        if let Some(base) = &self.fixture_root {
            return absolute(plain_absolute(base)?.join(fixture));
        }
        inherited
            .filter(|value| !value.is_empty())
            .map_or_else(default, |value| Ok(PathBuf::from(value)))
            .and_then(|path| plain_absolute(&path))
    }
}

/// Make a selected path absolute, or refuse a name that Windows would redirect.
///
/// `absolute` drops dots and spaces at the end of a name, so a later check would
/// see the neighbouring folder's name.
fn plain_absolute(path: &Path) -> io::Result<PathBuf> {
    for component in path.components() {
        if let Component::Normal(name) = component {
            validate_component(name).map_err(io::Error::other)?;
        }
    }
    absolute(path)
}

fn below_profile(profile: Option<&Path>, relative: &str) -> io::Result<PathBuf> {
    profile
        .filter(|home| !home.as_os_str().is_empty())
        .map(|home| home.join(relative))
        .ok_or_else(|| requires("a user profile folder"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    const APPLICATION: [&str; 4] = [
        "--leveldb-dir",
        "C:\\given\\leveldb",
        "--sessions-root",
        "C:\\given\\sessions",
    ];

    fn cli(options: &[&str]) -> Cli {
        Cli::try_parse_from([&["client"], options, &["merge-sessions"]].concat())
            .expect("command line")
    }

    /// Name every inherited value after its variable; no other variable may be read.
    fn inherited(name: &str) -> OsString {
        assert!(
            [
                "CCD_LEVELDB_DIR",
                "CCD_SESSIONS_ROOT",
                "CCD_SESSIONS_REGISTRY"
            ]
            .contains(&name),
            "{name}"
        );
        format!("C:\\inherited\\{name}").into()
    }

    /// Compare `leveldb`, `lock`, `sessions`, `registry` and `projects` in this order.
    fn assert_roots(paths: &Paths, expected: [&str; 5]) {
        let selected = [
            &paths.leveldb,
            &paths.lock,
            &paths.sessions,
            &paths.registry,
            &paths.projects,
        ];
        assert_eq!(selected, expected.map(PathBuf::from).each_ref());
    }

    /// ´test:unit:windows-each-root-follows-option-fixture-variable-and-profile´
    #[test]
    fn windows_each_root_follows_option_fixture_variable_and_profile() {
        let profile = Some(Path::new("C:\\profile"));
        let options = [
            &APPLICATION[..],
            &[
                "--sessions-registry",
                "C:\\given\\registry",
                "--projects-root",
                "C:\\given\\projects",
                "--fixture-root",
                "C:\\fixture",
            ],
        ]
        .concat();
        assert_roots(
            &cli(&options)
                .resolve_with(&|name| Some(inherited(name)), profile)
                .expect("option roots"),
            [
                "C:\\given\\leveldb",
                "C:\\given\\leveldb\\LOCK",
                "C:\\given\\sessions",
                "C:\\given\\registry",
                "C:\\given\\projects",
            ],
        );
        assert_roots(
            &cli(&["--fixture-root", "C:\\fixture"])
                .resolve_with(&|name| Some(inherited(name)), profile)
                .expect("fixture roots"),
            [
                "C:\\fixture\\application\\Local Storage\\leveldb",
                "C:\\fixture\\application\\Local Storage\\leveldb\\LOCK",
                "C:\\fixture\\application\\claude-code-sessions",
                "C:\\fixture\\registry",
                "C:\\fixture\\projects",
            ],
        );
        assert_roots(
            &cli(&[])
                .resolve_with(&|name| Some(inherited(name)), profile)
                .expect("inherited roots"),
            [
                "C:\\inherited\\CCD_LEVELDB_DIR",
                "C:\\inherited\\CCD_LEVELDB_DIR\\LOCK",
                "C:\\inherited\\CCD_SESSIONS_ROOT",
                "C:\\inherited\\CCD_SESSIONS_REGISTRY",
                "C:\\profile\\.claude\\projects",
            ],
        );
        assert_roots(
            &cli(&APPLICATION)
                .resolve_with(&|_| None, profile)
                .expect("profile roots"),
            [
                "C:\\given\\leveldb",
                "C:\\given\\leveldb\\LOCK",
                "C:\\given\\sessions",
                "C:\\profile\\.claude\\sessions",
                "C:\\profile\\.claude\\projects",
            ],
        );
    }

    /// No variable selects the projects, so the process environment cannot hide the default.
    /// ´test:unit:windows-default-projects-lie-under-the-host-profile-folder´
    #[test]
    fn windows_default_projects_lie_under_the_host_profile_folder() {
        let profile = env::home_dir().expect("profile folder");
        assert_eq!(
            cli(&APPLICATION).resolve().expect("roots").projects,
            absolute(profile.join(".claude\\projects")).expect("absolute default")
        );
    }

    /// ´test:unit:windows-redirected-root-names-refuse-from-every-source´
    #[test]
    fn windows_redirected_root_names_refuse_from_every_source() {
        let refused = |cli: &Cli, variable: &str| {
            let result = cli.resolve_with(
                &|name| (name == variable).then(|| "C:\\state.\\below".into()),
                Some(Path::new("C:\\profile")),
            );
            let text = result.err().expect("refused root").to_string();
            assert!(text.starts_with("name-not-representable: "), "{text}");
        };
        for option in [
            "--fixture-root",
            "--leveldb-dir",
            "--sessions-root",
            "--sessions-registry",
            "--projects-root",
        ] {
            for name in ["state.", "state ", "state.\\below", "NUL", "state:stream"] {
                let mut options = vec![option, name];
                if option != "--fixture-root" {
                    options.extend(["--fixture-root", "C:\\fixture"]);
                }
                refused(&cli(&options), "");
            }
        }
        refused(&cli(&APPLICATION[2..]), "CCD_LEVELDB_DIR");
        refused(&cli(&APPLICATION[..2]), "CCD_SESSIONS_ROOT");
        refused(&cli(&APPLICATION), "CCD_SESSIONS_REGISTRY");
    }
}
