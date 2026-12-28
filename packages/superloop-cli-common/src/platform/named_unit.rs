//! Units found by their name.
//!
//! A unit whose start record carries a name can be found by another process: a successor
//! ends what a recorded run left, or a program asks whether it runs inside a unit.
//!
//! A name is **no witness against the own account**. Another process of that account can
//! take it first, and nothing here shows who created the unit. A name also says nothing
//! about time: it is free again after the last handle of its unit has closed, and can
//! then stand for a new unit. [`open_named`] therefore asks for a process as well.
//!
//! The host looks a name up in the namespace of the caller. Without a prefix that is the
//! one of its logon session, and a process in a container is expected to have one of its
//! own. An absent name is therefore no statement about a unit that was started from another
//! session or from outside the container.
//!
//! Measured on Windows 11 build 26300: the name of a unit whose processes have ended is free
//! at once after its last handle has closed. Unmeasured: a name across sessions, which needs
//! a second session, and the name of a unit asked for by a process that a container confines
//! inside that unit.

use std::io;
use std::os::windows::io::{AsHandle as _, OwnedHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
};
use windows_sys::Win32::System::JobObjects::OpenJobObjectW;
use windows_sys::Win32::System::SystemServices::{JOB_OBJECT_QUERY, JOB_OBJECT_TERMINATE};

use super::SystemError;
use super::ffi::{own_handle, wide};
use super::process::{
    ProcessStamp, ProcessState, creation_stamp, open_process, own_process, process_identity,
};
use super::unit::{Members, UnitError, Usage, is_in_job};

/// Attempts, one pause apart, at a list that names every process that the host counts.
const LIST_ATTEMPTS: usize = 16;

/// Pause between two of these attempts.
const LIST_PAUSE: Duration = Duration::from_millis(10);

/// The unit of another process, held by a handle of its own.
///
/// The handle keeps the unit alive when its owner ends, so a caller drops the value soon.
/// Dropping it ends nothing while the owner holds the unit. If the owner has ended
/// meanwhile, this can be the last handle, and closing the last handle ends the unit.
#[derive(Debug)]
pub struct NamedUnit {
    members: Members,
}

impl NamedUnit {
    /// Identifier and creation stamp of the processes that belonged to the unit when the
    /// call began and have not ended: those that the job lists, and those that this value
    /// saw before and that have left the list. A process without a stamp cannot be
    /// observed and counts as live. An empty list is no proof of an end;
    /// [`NamedUnit::is_empty`] gives it.
    ///
    /// # Errors
    /// `System` when the list cannot be read, or stays incomplete for a moment longer
    /// than ending processes explain.
    pub fn processes(&self) -> Result<Vec<(u32, Option<ProcessStamp>)>, UnitError> {
        const OPERATION: &str = "named_unit::processes";
        for _ in 0..LIST_ATTEMPTS {
            let (listed, complete) = self.members.look()?;
            if !complete {
                std::thread::sleep(LIST_PAUSE);
                continue;
            }
            // An open handle keeps the identifier from passing on. One that the second look
            // still names therefore belongs to the process whose stamp is read here.
            let held = listed
                .into_iter()
                .map(|id| (id, open_process(OPERATION, id).ok()))
                .collect::<Vec<_>>();
            let (live, _) = self.members.look()?;
            return Ok(held
                .iter()
                .filter(|(id, _)| live.contains(id))
                .map(|(id, process)| {
                    let stamp = process
                        .as_ref()
                        .and_then(|process| creation_stamp(OPERATION, process.as_handle()).ok());
                    (*id, stamp)
                })
                .collect());
        }
        Err(SystemError::new(
            OPERATION,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "the process list stayed incomplete",
            ),
        )
        .into())
    }

    /// Whether the job counts no process, and the process named at the opening and every
    /// other one that this value saw has ended. The meaning is that of
    /// [`Unit::is_empty`](super::unit::Unit::is_empty). What the owner saw before is not
    /// known here.
    ///
    /// # Errors
    /// `System` when the count or the list cannot be read. An unreadable unit is not
    /// empty.
    pub fn is_empty(&self) -> Result<bool, UnitError> {
        Ok(self.members.have_ended()?)
    }

    /// Read the unit's accumulated use, including its ended processes.
    ///
    /// # Errors
    /// `System` when the accounting cannot be read.
    pub fn usage(&self) -> Result<Usage, UnitError> {
        Ok(self.members.usage()?)
    }

    /// End every process in the unit with `exit_code` and wait until each one seen has
    /// ended, as [`Unit::end`](super::unit::Unit::end) does. The result is false when one
    /// outlives the limit or stays unobservable; [`NamedUnit::processes`] names those that
    /// remain. A caller that itself belongs to the unit ends with it.
    ///
    /// # Errors
    /// `System` when the host refuses, or when the process list cannot be read before the
    /// forced end or at the limit. The end is forced and awaited in the second case too.
    pub fn end(&self, exit_code: u32, limit: Duration) -> Result<bool, UnitError> {
        Ok(self.members.end(exit_code, limit)?)
    }
}

/// Open the unit with this name that `member`, a process from a run record, belongs to.
///
/// The name alone can stand for a later unit. The recorded process, usually the first one
/// of the unit, is therefore held, its creation stamp compared and its membership read.
/// From then on the value stands for exactly this unit. A refusal has ended nothing.
///
/// `None` says only that the name does not exist in the namespace of the caller. From a
/// container or another logon session that says nothing about the unit. It is also no proof
/// that no process is left: a name goes with the last handle, and the job with its last
/// process.
///
/// A unit whose recorded process has ended while descendants run cannot be opened. Its
/// owner can end it, and it ends with its owner unless somebody else holds it.
///
/// # Errors
/// `MemberAbsent` when the recorded process has ended, or runs outside the unit that has
/// the name; `Denied` when the host refuses to open the unit or the process, also when
/// the identifier has passed to a protected process; `System` for any other failure, such
/// as a name that belongs to another kind of object.
pub fn open_named(name: &str, member: (u32, ProcessStamp)) -> Result<Option<NamedUnit>, UnitError> {
    const OPERATION: &str = "named_unit::open_named";
    let Some(job) = open_job(OPERATION, name, JOB_OBJECT_QUERY | JOB_OBJECT_TERMINATE)? else {
        return Ok(None);
    };
    let (process_id, stamp) = member;
    let process = open_process(OPERATION, process_id).map_err(|error| match error.code() {
        Some(ERROR_INVALID_PARAMETER) => UnitError::MemberAbsent,
        _ => refusal(error),
    })?;
    // The open handle keeps the identifier, so this observes the held process.
    match process_identity(process_id) {
        ProcessState::Live(found) if found == stamp => {}
        ProcessState::Unknown(reason) => {
            return Err(SystemError::new(OPERATION, io::Error::other(reason)).into());
        }
        _ => return Err(UnitError::MemberAbsent),
    }
    if !is_in_job(process.as_handle(), job.as_handle())? {
        return Err(UnitError::MemberAbsent);
    }
    Ok(Some(NamedUnit {
        members: Members::new(job, process, false),
    }))
}

/// Whether the calling process belongs to the unit with this name.
///
/// `None` says that the name does not exist in the namespace of the caller, which is another
/// answer than `Some(false)`. It does not say that the caller runs in no unit: a process in
/// a container or in another logon session can belong to the unit and not find its name.
/// The call needs only the right to query the unit and holds nothing afterwards.
///
/// # Errors
/// `Denied` when the host refuses to open the unit; `System` for any other failure.
pub fn in_named_unit(name: &str) -> Result<Option<bool>, UnitError> {
    let Some(job) = open_job("named_unit::in_named_unit", name, JOB_OBJECT_QUERY)? else {
        return Ok(None);
    };
    Ok(Some(is_in_job(own_process(), job.as_handle())?))
}

fn refusal(error: SystemError) -> UnitError {
    if error.code() == Some(ERROR_ACCESS_DENIED) {
        UnitError::Denied
    } else {
        error.into()
    }
}

/// Open the job with this name, not inheritable. `None` means that the caller's
/// namespace does not have the name.
#[allow(unsafe_code)]
fn open_job(
    operation: &'static str,
    name: &str,
    access: u32,
) -> Result<Option<OwnedHandle>, UnitError> {
    let name = wide(operation, name)?;
    // SAFETY: the name is terminated and lives for the call, whose result is null or a new
    // handle that nothing else owns.
    match unsafe { own_handle(operation, OpenJobObjectW(access, 0, name.as_ptr())) } {
        Ok(job) => Ok(Some(job)),
        Err(error) if error.code() == Some(ERROR_FILE_NOT_FOUND) => Ok(None),
        Err(error) => Err(refusal(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::{NamedUnit, in_named_unit, open_named};
    use crate::platform::ffi::{SecurityDescriptor, own_handle, record_size, wide};
    use crate::platform::process::{ProcessStamp, ProcessState, process_identity};
    use crate::platform::unit::{StartRecord, Stream, Unit, UnitError, Wait, spawn, test_role};
    use std::ffi::OsString;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::windows::io::OwnedHandle;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::JobObjects::CreateJobObjectW;
    use windows_sys::Win32::System::Threading::CreateEventW;

    const ROLE_ENV: &str = "SUPERLOOP_NAMED_UNIT_TEST_ROLE";
    const NAME_ENV: &str = "SUPERLOOP_NAMED_UNIT_TEST_NAME";
    const WORK_ENV: &str = "SUPERLOOP_NAMED_UNIT_TEST_WORK";
    const PATIENCE: Duration = Duration::from_secs(30);

    /// Exit code of a role that ran to its end. A harness that finds no role reports zero.
    const ROLE_DONE: u32 = 23;

    fn unit_name(test: &str) -> String {
        format!("superloop-named-unit-{test}-{}", std::process::id())
    }

    fn role(role: &str) -> StartRecord {
        test_role(
            concat!(module_path!(), "::named_unit_child_role"),
            ROLE_ENV,
            role,
        )
    }

    fn start_sleeper(name: &str) -> Unit {
        let mut record = role("sleep");
        record.name = Some(name.into());
        spawn(record).expect("start")
    }

    fn first_of(unit: &Unit) -> (u32, ProcessStamp) {
        (unit.process_id(), unit.stamp())
    }

    fn opened(name: &str, member: (u32, ProcessStamp)) -> NamedUnit {
        open_named(name, member).expect("open").expect("named unit")
    }

    fn assert_member_absent(name: &str, member: (u32, ProcessStamp), context: &str) {
        let refused = open_named(name, member);
        assert!(
            matches!(refused, Err(UnitError::MemberAbsent)),
            "{context}: {refused:?}"
        );
    }

    fn own_identity() -> (u32, ProcessStamp) {
        let id = std::process::id();
        let ProcessState::Live(stamp) = process_identity(id) else {
            panic!("this process runs");
        };
        (id, stamp)
    }

    fn is_live((id, stamp): (u32, ProcessStamp)) -> bool {
        process_identity(id) == ProcessState::Live(stamp)
    }

    fn assert_ends(member: (u32, ProcessStamp), context: &str) {
        let began = Instant::now();
        while is_live(member) {
            assert!(began.elapsed() < PATIENCE, "{context}: the process runs on");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A process of this test program that owns the unit `name`: the interpreter and two
    /// descendants, which all work in `work`. A line of input ends the owner without a drop.
    fn start_owner(name: &str, work: &Path) -> (Unit, (u32, ProcessStamp)) {
        let mut record = role("owner");
        record.environment.extend([
            (NAME_ENV.into(), name.into()),
            (WORK_ENV.into(), work.into()),
        ]);
        record.stdin = Stream::Pipe;
        record.stdout = Stream::Pipe;
        let mut owner = spawn(record).expect("start");
        let output = BufReader::new(owner.stdout.take().expect("pipe"));
        // The harness writes lines of its own before the report.
        let report = output
            .lines()
            .map(|line| line.expect("report"))
            .find_map(|line| Some(line.strip_prefix("member ")?.to_owned()))
            .expect("the owner reports");
        let (id, stamp) = report.split_once(' ').expect("two numbers");
        let stamp = ProcessStamp::from_raw(stamp.parse().expect("stamp"));
        (owner, (id.parse().expect("identifier"), stamp))
    }

    /// Child side of the tests in this module.
    ///
    /// ´test:unit:named-unit-child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their child process"]
    #[expect(clippy::exit, reason = "the owner ends without dropping its unit")]
    fn named_unit_child_role() {
        let Some(name) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        match name.to_str().expect("role") {
            "sleep" => std::thread::sleep(PATIENCE * 4),
            "member" => {
                let name = std::env::var(NAME_ENV).expect("name");
                assert_eq!(in_named_unit(&name).expect("inside"), Some(true));
            }
            "owner" => {
                let system = std::env::var_os("SystemRoot").expect("system folder");
                let ping = "ping.exe -n 600 127.0.0.1";
                let line = format!("start /b {ping} & {ping}");
                let mut record = role("unused");
                record.program = PathBuf::from(system).join("System32").join("cmd.exe");
                record.arguments = ["/d", "/c", &line].map(OsString::from).to_vec();
                record.directory = std::env::var_os(WORK_ENV).expect("directory").into();
                record.name = Some(std::env::var(NAME_ENV).expect("name"));
                let unit = spawn(record).expect("start");
                let began = Instant::now();
                while unit.process_ids().expect("list").len() < 3 {
                    assert!(began.elapsed() < PATIENCE, "the descendants do not start");
                    std::thread::sleep(Duration::from_millis(10));
                }
                let (id, stamp) = first_of(&unit);
                // The harness can leave an unfinished line before the report.
                writeln!(std::io::stdout(), "\nmember {id} {}", stamp.as_raw()).expect("report");
                std::io::stdin().read_line(&mut String::new()).expect("go");
                // The value is not dropped, as when its owner dies.
                std::mem::forget(unit);
            }
            unknown => panic!("unknown role {unknown}"),
        }
        std::process::exit(ROLE_DONE.cast_signed());
    }

    /// After the confirmed end no process works in the directory, so its removal succeeds.
    ///
    /// ´test:unit:a-unit-of-another-process-is-found-and-ended´
    #[test]
    fn a_unit_of_another_process_is_found_and_ended() {
        let folder = tempfile::tempdir().expect("folder");
        let work = folder.path().join("work");
        std::fs::create_dir(&work).expect("directory");
        let name = unit_name("ended");
        let (owner, member) = start_owner(&name, &work);

        let unit = opened(&name, member);
        let processes = unit
            .processes()
            .expect("list")
            .into_iter()
            .map(|(id, stamp)| (id, stamp.expect("own processes are observable")))
            .collect::<Vec<_>>();
        assert!(processes.len() >= 3, "{processes:?}");
        assert!(processes.contains(&member));
        assert!(processes.iter().all(|process| is_live(*process)));
        assert!(!processes.contains(&first_of(&owner)));
        assert!(!unit.is_empty().expect("count"));
        assert!(unit.usage().expect("usage").total_processes >= 3);

        assert!(unit.end(7, PATIENCE).expect("end"));
        assert!(!processes.iter().any(|process| is_live(*process)));
        std::fs::remove_dir(&work).expect("no process works in the directory");
        assert!(unit.is_empty().expect("count"));
        assert_eq!(unit.processes().expect("list"), Vec::new());
        assert!(is_live(first_of(&owner)));
        // The owner still holds the unit, so the name stays taken without a live member.
        assert_member_absent(&name, member, "ended unit");
    }

    /// ´test:unit:a-free-unit-name-gives-no-unit´
    #[test]
    fn a_free_unit_name_gives_no_unit() {
        let name = unit_name("free");
        assert!(open_named(&name, own_identity()).expect("open").is_none());
        assert_eq!(in_named_unit(&name).expect("query"), None);
        // A cut name would be free as well.
        let cut = format!("{name}\0rest");
        assert!(matches!(
            open_named(&cut, own_identity()),
            Err(UnitError::System(_))
        ));
        assert!(matches!(in_named_unit(&cut), Err(UnitError::System(_))));
    }

    /// The second start also shows that the name is free at once after the last handle.
    ///
    /// ´test:unit:a-reused-unit-name-does-not-reach-the-new-unit´
    #[test]
    fn a_reused_unit_name_does_not_reach_the_new_unit() {
        let name = unit_name("reused");
        let old = start_sleeper(&name);
        let recorded = first_of(&old);
        assert!(old.end(1, PATIENCE).expect("end"));
        drop(old);

        let new = start_sleeper(&name);
        let (id, stamp) = first_of(&new);
        assert_member_absent(&name, recorded, "process of the old unit");
        let earlier = ProcessStamp::from_raw(stamp.as_raw() - 1);
        assert_member_absent(&name, (id, earlier), "other stamp");
        assert_member_absent(&name, own_identity(), "live process outside the unit");
        // The host opens the same process for this number, which is not its identifier.
        assert_member_absent(&name, (id + 1, stamp), "other identifier");
        let waited = new.wait(Some(Duration::from_millis(200))).expect("wait");
        assert_eq!(waited, Wait::DeadlineReached);
        drop(opened(&name, (id, stamp)));
    }

    /// ´test:unit:a-process-knows-its-unit-by-name´
    #[test]
    fn a_process_knows_its_unit_by_name() {
        let name = unit_name("member");
        let mut record = role("member");
        record.name = Some(name.clone());
        record
            .environment
            .push((NAME_ENV.into(), name.clone().into()));
        let unit = spawn(record).expect("start");
        let waited = unit.wait(Some(PATIENCE)).expect("wait");
        assert_eq!(waited, Wait::Exited(ROLE_DONE));
        assert_eq!(in_named_unit(&name).expect("outside"), Some(false));
        // The query has kept no handle that would hold the name.
        drop(unit);
        assert_eq!(in_named_unit(&name).expect("query"), None);
    }

    /// ´test:unit:dropping-a-named-unit-ends-nothing´
    #[test]
    fn dropping_a_named_unit_ends_nothing() {
        let name = unit_name("dropped");
        let unit = start_sleeper(&name);
        drop(opened(&name, first_of(&unit)));
        let waited = unit.wait(Some(Duration::from_millis(500))).expect("wait");
        assert_eq!(waited, Wait::DeadlineReached);
    }

    /// Without the open value the same unit ends with its owner.
    ///
    /// ´test:unit:an-open-named-unit-outlives-its-owner´
    #[test]
    fn an_open_named_unit_outlives_its_owner() {
        let folder = tempfile::tempdir().expect("folder");
        for held in [true, false] {
            let name = unit_name(if held { "held" } else { "left" });
            let (mut owner, member) = start_owner(&name, folder.path());
            let unit = held.then(|| opened(&name, member));
            let mut input = owner.stdin.take().expect("pipe");
            input.write_all(b"\n").expect("go");
            let waited = owner.wait(Some(PATIENCE)).expect("wait");
            assert_eq!(waited, Wait::Exited(ROLE_DONE));
            if let Some(unit) = unit {
                std::thread::sleep(Duration::from_millis(500));
                assert!(is_live(member));
                assert!(!unit.is_empty().expect("count"));
                // This is the last handle now.
                drop(unit);
            }
            assert_ends(member, &name);
        }
    }

    /// A named job whose access rule is `rule`.
    #[allow(unsafe_code)]
    fn job_with_rule(name: &str, rule: &str) -> OwnedHandle {
        let name = wide("probe", name).expect("name");
        let descriptor = SecurityDescriptor::from_sddl("probe", rule).expect("rule");
        let attributes = SECURITY_ATTRIBUTES {
            nLength: record_size::<SECURITY_ATTRIBUTES>(),
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        // SAFETY: the attributes, their descriptor and the terminated name live for the
        // call, whose result is null or a new handle that nothing else owns.
        unsafe {
            own_handle(
                "probe",
                CreateJobObjectW(&raw const attributes, name.as_ptr()),
            )
        }
        .expect("job")
    }

    /// The first job admits nobody, the second one only the right to query.
    ///
    /// ´test:unit:a-refused-named-unit-is-not-a-free-name´
    #[test]
    fn a_refused_named_unit_is_not_a_free_name() {
        let closed = unit_name("closed");
        let _closed = job_with_rule(&closed, "D:P");
        assert!(matches!(in_named_unit(&closed), Err(UnitError::Denied)));
        let refused = open_named(&closed, own_identity());
        assert!(matches!(refused, Err(UnitError::Denied)), "{refused:?}");

        let readable = unit_name("readable");
        let _readable = job_with_rule(&readable, "D:P(A;;0x4;;;WD)");
        assert_eq!(in_named_unit(&readable).expect("query"), Some(false));
        let refused = open_named(&readable, own_identity());
        assert!(matches!(refused, Err(UnitError::Denied)), "{refused:?}");
    }

    /// ´test:unit:a-name-of-another-object-is-an-error´
    #[test]
    #[allow(unsafe_code)]
    fn a_name_of_another_object_is_an_error() {
        let name = unit_name("event");
        let text = wide("probe", &name).expect("name");
        // SAFETY: null attributes select the defaults and the name is terminated; the
        // result is null or a new handle that nothing else owns.
        let _event =
            unsafe { own_handle("probe", CreateEventW(std::ptr::null(), 1, 0, text.as_ptr())) }
                .expect("event");
        assert!(matches!(in_named_unit(&name), Err(UnitError::System(_))));
        let refused = open_named(&name, own_identity());
        assert!(matches!(refused, Err(UnitError::System(_))), "{refused:?}");
    }
}
