//! Windows sibling of the inbox presence check.
//!
//! No shell takes part: the entry starts this program's private word `_list-inbox`,
//! whose whole output is `1`, `unavailable` or nothing. One kill unit holds the entry
//! chain and ends with the check.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::windows::process::ExitStatusExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Output};
use std::time::{Duration, Instant};

use superloop_cli_common::platform::collect::{CollectError, collect};
use superloop_cli_common::platform::unit::{Limits, StartRecord, Stream, spawn};
use superloop_cli_common::platform::{detail, process};

use crate::registry::Boundary;
use crate::runner::passed_environment;
use crate::{
    CommandOutput, CommandSpec, LoopError, LoopRecord, RunError, Runner, load_registry,
    private_home, registry_path,
};

const DEADLINE: Duration = Duration::from_secs(5);
/// Most bytes of one stream of the entry.
const OUTPUT_LIMIT: usize = 8192;

fn entry(home: &Path) -> PathBuf {
    let deployed = home.join(".local/bin/superloop.exe");
    if !matches!(fs::metadata(&deployed), Err(error) if error.kind() == io::ErrorKind::NotFound) {
        return deployed;
    }
    env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| env::split_paths(&paths).collect::<Vec<_>>())
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join("superloop.exe"))
        .find(|path| path.is_file())
        .unwrap_or(deployed)
}

/// The folder that the entered process lists for the `inbox` of the caller.
///
/// With `lock` the deadline ends the entry program with the entry, before it could close
/// the area, and even a listing in time would open the area to the owner's other programs.
/// With `entry-service` the caller names the inbox below the home of the registry row,
/// which lies in the profile. A folder left there would answer for the wrong inbox, so the
/// same place below `loop_home`, the loop's area, takes its part.
fn listed(
    row: &LoopRecord,
    inbox: &Path,
    loop_home: impl FnOnce(&LoopRecord) -> Result<PathBuf, LoopError>,
) -> Result<PathBuf, LoopError> {
    let refused = |property| Err(LoopError::host_unsupported("inbox listing", property));
    match row.boundary {
        Boundary::Owner => Ok(inbox.to_owned()),
        Boundary::Lock => refused("an orderly end of the lock"),
        Boundary::EntryService => match inbox.strip_prefix(&row.home) {
            Ok(place)
                if place
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))) =>
            {
                Ok(loop_home(row)?.join(place))
            }
            _ => refused("an inbox below the loop's home"),
        },
    }
}

/// Runs the question for the area in what is left of the check's time.
struct Within(Instant);

impl Runner for Within {
    fn run(&mut self, request: &CommandSpec) -> Result<CommandOutput, RunError> {
        let started = Instant::now();
        let failed = |detail| RunError {
            wall: started.elapsed(),
            detail,
        };
        let (program, arguments) = request
            .argv
            .split_first()
            .ok_or_else(|| failed(String::from("entry unavailable: no program")))?;
        let arguments = arguments.iter().map(OsString::from).collect();
        let output = bounded(Path::new(program), arguments, self.0, DEADLINE).map_err(failed)?;
        Ok(CommandOutput {
            status: output.status.code().unwrap_or(1),
            stdout: output.stdout,
            stderr: output.stderr,
            wall: started.elapsed(),
        })
    }
}

/// Inspect inbox presence through the program's own word under the public loop entry.
///
/// `inbox` names the folder below the home of the registry row. With `entry-service` the
/// same folder of the loop's area is listed, and the one in the profile never.
///
/// # Errors
/// Returns a named failure when the registry does not hold the loop, for a loop with
/// the boundary `lock`, for one with `entry-service` whose area no installed entry program
/// names, and when the entry cannot run or complete its listing.
pub fn run(home: &Path, loop_name: &str, inbox: &Path) -> Result<Output, String> {
    let mut within = Within(Instant::now());
    let registry = registry_path(env::var_os("ENTER_LOOP_REGISTRY").as_deref(), home);
    let inbox = load_registry(&registry)
        .and_then(|registry| registry.row(loop_name, home))
        .and_then(|row| listed(&row, inbox, |row| private_home(row, &mut within)))
        .map_err(|refusal| refusal.message().to_owned())?;
    let path = entry(home);
    let arguments = vec![
        OsString::from("enter"),
        OsString::from(loop_name),
        OsString::from("--"),
        path.clone().into_os_string(),
        OsString::from("_list-inbox"),
        inbox.into_os_string(),
    ];
    let output = bounded(&path, arguments, within.0, DEADLINE)
        .map_err(|error| format!("{error}; entry={}", path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "follower failed loop={loop_name} entry={} status={} detail={}",
            path.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output)
}

/// Refuse the list of host steps. A loop has none there, because a named launch and the
/// commands that record a step need a durable record.
///
/// # Errors
/// Always returns the named refusal for the adapter's unknown line.
pub fn wait_summary(_home: &Path, _loop_name: &str) -> Result<Output, String> {
    let refusal = LoopError::host_unsupported("host step listing", "durable-launch-record");
    Err(refusal.message().to_owned())
}

/// Run one program in the caller's folder and environment until `deadline` after
/// `started`. Nobody stops the check from outside: a stop event of this process does not
/// reach it, and the deadline ends it. Its processes have ended on return, or the error
/// says that this is unconfirmed.
fn bounded(
    program: &Path,
    arguments: Vec<OsString>,
    started: Instant,
    deadline: Duration,
) -> Result<Output, String> {
    let failed = |error: &dyn std::error::Error| format!("entry unavailable: {}", detail(error));
    let unit = spawn(StartRecord {
        program: program.to_owned(),
        arguments,
        environment: passed_environment(),
        directory: env::current_dir().map_err(|error| failed(&error))?,
        inherited: Vec::new(),
        stdin: Stream::Null,
        stdout: Stream::Pipe,
        stderr: Stream::Pipe,
        priority: process::priority().map_err(|error| failed(&error))?,
        limits: Limits::default(),
        stop_event: false,
        name: None,
    })
    .map_err(|error| failed(&error))?;
    let left = deadline.saturating_sub(started.elapsed());
    let collected = collect(unit, None, OUTPUT_LIMIT, left).map_err(|error| match error {
        CollectError::Deadline => {
            format!("listing timed out after {} s", deadline.as_secs())
        }
        CollectError::OutputExceeded(_) => {
            format!("captured-output-exceeded: one stream passed {OUTPUT_LIMIT} bytes")
        }
        error => format!("listing failed: {}", detail(&error)),
    })?;
    Ok(Output {
        status: ExitStatus::from_raw(collected.code),
        stdout: collected.stdout,
        stderr: collected.stderr,
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::Output;
    use std::time::{Duration, Instant};

    use superloop_cli_common::platform::unit::{INHERITED_ENV, STOP_EVENT_ENV};

    use super::{DEADLINE, Within, bounded, entry, listed, run, wait_summary};
    use crate::{CommandSpec, IoMode, LoopError, Runner as _, load_registry};

    const PATIENCE: Duration = Duration::from_secs(30);

    fn system(program: &str) -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").expect("system folder"))
            .join("System32")
            .join(program)
    }

    fn interpreter(command: &str) -> Result<Output, String> {
        let arguments = ["/d", "/c", command].map(OsString::from).to_vec();
        bounded(&system("cmd.exe"), arguments, Instant::now(), PATIENCE)
    }

    /// ´claim:loophome:windows-listing-returns-both-streams-and-the-exit-status´
    /// ´test:unit:windows-listing-returns-streams-and-status´
    #[test]
    fn windows_listing_returns_streams_and_status() {
        let output = interpreter("echo 1&echo word>&2&exit 3").expect("listing");
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(output.stdout, b"1\r\n");
        assert_eq!(output.stderr, b"word\r\n");
    }

    /// ´claim:loophome:windows-listing-refuses-a-stream-above-its-bound´
    /// ´test:unit:windows-listing-refuses-output-above-its-bound´
    #[test]
    fn windows_listing_refuses_output_above_its_bound() {
        let error = interpreter("for /l %i in (1,1,2000) do @echo 0123456789")
            .expect_err("oversized output");
        assert_eq!(
            error,
            "captured-output-exceeded: one stream passed 8192 bytes"
        );
    }

    /// ´claim:loophome:windows-listing-returns-at-its-deadline-from-an-unfinished-program´
    /// ´test:unit:windows-listing-ends-at-its-deadline´
    #[test]
    fn windows_listing_ends_at_its_deadline() {
        let started = Instant::now();
        let arguments = ["-n", "60", "127.0.0.1"].map(OsString::from).to_vec();
        let error = bounded(
            &system("PING.EXE"),
            arguments,
            started,
            Duration::from_secs(1),
        )
        .expect_err("unfinished program");
        assert_eq!(error, "listing timed out after 1 s");
        assert!(started.elapsed() < PATIENCE);
    }

    /// Both entries name objects of the process that carries them, and a start refuses them.
    /// The child of this test has them in its environment, one in another letter case.
    ///
    /// ´claim:loophome:windows-listing-passes-no-stop-event-and-no-announced-objects-of-its-caller´
    /// ´test:unit:windows-listing-leaves-out-the-callers-own-objects´
    #[test]
    fn windows_listing_leaves_out_the_callers_own_objects() {
        const FIXTURE: &str = "LOOP_HOME_LISTING_FIXTURE";
        if std::env::var_os(FIXTURE).is_none() {
            let output = std::process::Command::new(std::env::current_exe().expect("test image"))
                .args([
                    "entry_listing::tests::windows_listing_leaves_out_the_callers_own_objects",
                    "--exact",
                ])
                .env(FIXTURE, "1")
                .env(STOP_EVENT_ENV, "4")
                .env(INHERITED_ENV.to_ascii_lowercase(), "4,8")
                .output()
                .expect("child test");
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
            return;
        }
        for own in [STOP_EVENT_ENV, INHERITED_ENV] {
            assert!(std::env::var_os(own).is_some(), "{own}");
        }
        let command = format!("set {FIXTURE}&set SUPERLOOP_");
        let output = interpreter(&command).expect("listing beside the caller's own objects");
        let passed = String::from_utf8_lossy(&output.stdout).to_ascii_uppercase();
        assert!(passed.contains(&format!("{FIXTURE}=1")), "{passed}");
        for own in [STOP_EVENT_ENV, INHERITED_ENV] {
            assert!(!passed.contains(own), "{passed}");
        }
    }

    /// A profile whose registry holds `alpha` with `owner`, `beta` with `entry-service`
    /// and `gamma` with `lock`.
    struct Home(PathBuf);

    impl Home {
        fn new(label: &str) -> Self {
            let home = Self(
                std::env::temp_dir().join(format!("loop-home-{label}-{}", std::process::id())),
            );
            std::fs::create_dir_all(home.0.join(".config/loops")).expect("fixture");
            std::fs::write(
                home.registry(),
                "namespace = 'org.superloop-tools.loophome.registry'\nversion = [1, 0, 0]\nloops = [\n  { name = 'alpha', launch = 'work', boundary = 'owner' },\n  { name = 'beta', launch = 'work', boundary = 'entry-service' },\n  { name = 'gamma', launch = 'work', boundary = 'lock' },\n]\n",
            )
            .expect("registry");
            home
        }

        fn registry(&self) -> PathBuf {
            self.0.join(".config/loops/registry.toml")
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    /// ´claim:loophome:windows-listing-refuses-a-loop-with-the-lock-and-an-unknown-loop´
    /// ´test:unit:windows-listing-refuses-a-lock-loop-and-an-unknown-one´
    #[test]
    fn windows_listing_refuses_a_lock_loop_and_an_unknown_one() {
        let home = Home::new("listing-lock");
        for (name, message) in [
            (
                "gamma",
                "host-unsupported: inbox listing requires an orderly end of the lock",
            ),
            ("delta", "unknown loop: delta"),
        ] {
            let inbox = home.0.join(".var/loops").join(name).join("mail/inbox");
            std::fs::create_dir_all(inbox.join("letter")).expect("inbox");
            let listed = run(&home.0, name, &inbox);
            assert_eq!(listed.expect_err("refused loop"), message);
        }
    }

    /// ´claim:loophome:windows-host-step-summary-refuses-by-name´
    /// ´test:unit:windows-host-step-summary-refuses´
    #[test]
    fn windows_host_step_summary_refuses() {
        let refusal = wait_summary(Path::new(r"D:\absent"), "alpha").expect_err("host steps");
        assert_eq!(
            refusal,
            "host-unsupported: host step listing requires durable-launch-record"
        );
    }

    /// The folder in the profile holds an entry, which is not the service loop's mail.
    ///
    /// ´claim:loophome:windows-listing-reads-a-service-loops-inbox-in-its-area-and-never-in-the-profile´
    /// ´test:unit:windows-listing-takes-a-service-inbox-from-the-area´
    #[test]
    fn windows_listing_takes_a_service_inbox_from_the_area() {
        let home = Home::new("listing-area");
        let registry = load_registry(&home.registry()).expect("registry");
        let [alpha, beta] = ["alpha", "beta"].map(|name| registry.row(name, &home.0).expect("row"));
        let inbox = beta.home.join("mail/inbox");
        std::fs::create_dir_all(inbox.join("letter")).expect("inbox");
        let area = Path::new(r"D:\areas\beta");
        let found = listed(&beta, &inbox, |row| {
            assert_eq!(row.name, "beta");
            Ok(area.to_owned())
        })
        .expect("inbox of the area");
        assert_eq!(found, area.join("mail/inbox"));
        assert!(!found.starts_with(&home.0));

        let unasked = |_: &_| -> Result<PathBuf, LoopError> { panic!("no question") };
        for foreign in [
            home.0.join("mail/inbox"),
            beta.home.join("../alpha/mail/inbox"),
            alpha.home.join("mail/inbox"),
            PathBuf::from("mail/inbox"),
        ] {
            let refusal = listed(&beta, &foreign, unasked).expect_err("foreign inbox");
            assert_eq!(refusal.status(), 2);
            assert_eq!(
                refusal.message(),
                "host-unsupported: inbox listing requires an inbox below the loop's home"
            );
        }

        // A service loop out of reach refuses itself and leaves the owner's loop alone.
        let absent = LoopError::host_unsupported("private-home", "the entry service");
        let refusal = listed(&beta, &inbox, |_| Err(absent.clone()));
        assert_eq!(refusal, Err(absent));
        let own = alpha.home.join("mail/inbox");
        assert_eq!(listed(&alpha, &own, unasked), Ok(own.clone()));
    }

    /// ´claim:loophome:windows-listing-spends-one-deadline-on-the-area-question-and-the-listing´
    /// ´test:unit:windows-listing-question-ends-with-the-shared-deadline´
    #[test]
    fn windows_listing_question_ends_with_the_shared_deadline() {
        let started = Instant::now();
        let spent = started.checked_sub(DEADLINE).expect("time of the host");
        let ping = system("PING.EXE").into_os_string().into_string();
        let failure = Within(spent)
            .run(&CommandSpec {
                label: String::from("private-home"),
                argv: [ping.expect("path text").as_str(), "-n", "60", "127.0.0.1"]
                    .map(str::to_owned)
                    .to_vec(),
                io: IoMode::Capture,
                descriptors: crate::CommandDescriptors::default(),
            })
            .expect_err("spent time");
        assert_eq!(failure.detail, "listing timed out after 5 s");
        assert!(started.elapsed() < PATIENCE);
    }

    /// ´claim:loophome:windows-listing-names-the-deployed-entry-that-cannot-start´
    /// ´test:unit:windows-listing-names-an-unusable-entry´
    #[test]
    fn windows_listing_names_an_unusable_entry() {
        let fixture = Home::new("listing-entry");
        let home = &fixture.0;
        // A folder in the place of the deployed program stops the search in PATH.
        let deployed = home.join(".local/bin/superloop.exe");
        std::fs::create_dir_all(&deployed).expect("fixture");
        let chosen = entry(home);
        let error = run(home, "alpha", Path::new("inbox")).expect_err("no program");
        assert_eq!(chosen, deployed);
        assert!(error.starts_with("entry unavailable: "), "{error}");
        assert!(
            error.ends_with(&format!("; entry={}", deployed.display())),
            "{error}"
        );
    }
}
