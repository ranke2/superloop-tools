//! First program of a confined worker, in the role that `data/box-init` has in a box.
//!
//! It checks the container and the runtime folder of its run, offers the run's vendor
//! proxy on the container's loopback address, and starts the worker. Windows cannot
//! replace a process, so this one stays, passes a stop request on and ends with the
//! worker's status. The worker ends too when the forwarding ends.
//!
//! No measurement shows that a container without a network capability reaches its own
//! loopback address or a channel of a process outside. The command therefore refuses
//! after its checks. It adds neither a loopback exemption nor a firewall rule.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

use superloop_cli_common::platform::access::{AccessPolicy, verify_exact};
use superloop_cli_common::platform::channel::{Connection, Incoming, Outgoing, connect};
use superloop_cli_common::platform::dir::{Access, Dir};
use superloop_cli_common::platform::identity::{Principal, Role, TokenIdentity};
use superloop_cli_common::platform::unit::{StopSignal, Wait, spawn};

use crate::engine::run_profile;
use crate::engine_gate::proxy_channel;
use crate::error::LaneError;
use crate::host_refusal::{detail, refused};
use crate::program_start::{inherited_record, missing_property};

const COMMAND: &str = "_box-init";
/// Whether everything that the way to the proxy needs was shown. It opens only when all
/// of these hold:
///
/// - A container reaches its own loopback address and the channel of a process outside.
/// - No process outside the container reaches the listener of [`forward`]. The loopback
///   address belongs to the whole host, not to the container as on Linux. A foreign
///   client would pass the proxy's admission as this run and appear in its record. If
///   one reaches the listener, each TCP client must be attested before it is carried.
///
/// The ignored tests of this module measure the first, and the second for a process of the
/// owner's account and for another container. Other accounts need their own measurement.
const MEASURED: bool = false;
/// Limit of one connection to the proxy's channel.
const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// An established tunnel has no limit of its own.
const UNLIMITED: Duration = Duration::MAX;
/// Time between two looks at the forwarding and at the stop event.
const POLL: Duration = Duration::from_millis(100);
/// Names by which vendor programs find a proxy, or pass it over.
const PROXY_VARIABLES: [&str; 4] = ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"];

/// Serve `_box-init LOOP RUN RUNTIME_DIR PROGRAM [ARG...]` and return the worker's status.
///
/// # Errors
///
/// `usage`; `name-not-representable` for names without a profile;
/// `identity-strength-insufficient` outside the container of the run;
/// `runtime-directory` for a folder that is not empty or that has another access rule;
/// `unmeasured-combination` once these checks passed.
pub fn command(operands: &[OsString]) -> Result<u8, LaneError> {
    enter(&TokenIdentity::current().map_err(failure)?, operands)
}

fn enter(own: &TokenIdentity, operands: &[OsString]) -> Result<u8, LaneError> {
    let usage = || {
        LaneError::input(
            "usage",
            format!("usage: {COMMAND} LOOP RUN RUNTIME_DIR PROGRAM [ARG...]"),
        )
    };
    let [loop_name, run, runtime, program, arguments @ ..] = operands else {
        return Err(usage());
    };
    let (Some(loop_name), Some(run)) = (loop_name.to_str(), run.to_str()) else {
        return Err(usage());
    };
    let profile = run_profile(loop_name, run)?;
    let container = Principal::for_role(loop_name, Role::Run(run)).map_err(failure)?;
    if own.container.as_ref() != Some(&container) {
        return Err(LaneError::input(
            "identity-strength-insufficient",
            format!("{COMMAND} requires the container of its run"),
        ));
    }
    check_runtime(Path::new(runtime), &own.user, &container)?;
    if !MEASURED {
        return Err(LaneError::input(
            "unmeasured-combination",
            "a container that reaches its vendor proxy through its loopback address and a channel",
        ));
    }
    let (address, forwarding) =
        forward(proxy_channel(&profile), own.user.clone()).map_err(failure)?;
    run_worker(Path::new(program), arguments.to_vec(), address, forwarding)
}

fn failure(error: impl std::error::Error) -> LaneError {
    LaneError::operation("box-init", detail(&error))
}

fn record(args: std::fmt::Arguments<'_>) {
    let _written = writeln!(io::stderr().lock(), "box-init: {args}");
}

/// Accept only an empty folder with exactly the rule that the home gives to a folder of
/// the worker: the owner has everything, the run changes the content, and nobody else
/// has an entry. It takes the place of the owner and the mode 0700 of the Unix form.
fn check_runtime(path: &Path, owner: &Principal, run: &Principal) -> Result<(), LaneError> {
    let refusal = |reason: String| {
        LaneError::input("runtime-directory", format!("{}: {reason}", path.display()))
    };
    let folder =
        Dir::open_root_with(path, Access::Read).map_err(|error| refusal(detail(&error)))?;
    let rule = AccessPolicy::owner_and_writer(owner.clone(), run.clone()).for_subtree();
    verify_exact(folder.as_handle(), &rule).map_err(|error| refusal(detail(&error)))?;
    if !folder
        .read_dir()
        .map_err(|error| refusal(detail(&error)))?
        .is_empty()
    {
        return Err(refusal("it is not empty".to_owned()));
    }
    Ok(())
}

/// Listen on a free loopback port and carry each connection to the proxy's channel. The
/// thread returns only with the error that ended the listening.
fn forward(channel: String, owner: Principal) -> io::Result<(SocketAddr, JoinHandle<io::Error>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let serving = Builder::new().spawn(move || {
        loop {
            match listener.accept() {
                Ok((client, _)) => dispatch(client, channel.clone(), owner.clone()),
                // The client withdrew its connection before it was accepted.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(error) => return error,
            }
        }
    })?;
    Ok((address, serving))
}

/// Carry one connection on its own thread. A failure ends this connection alone.
fn dispatch(client: TcpStream, channel: String, owner: Principal) {
    let started = Builder::new().spawn(move || match proxy(&channel, &owner) {
        // The proxy reports what it carried; a broken tunnel concerns its client only.
        Ok(server) => drop(relay(server, client)),
        Err(error) => record(format_args!("{error}")),
    });
    if let Err(error) = started {
        record(format_args!("connection thread: {error}"));
    }
}

/// Connect to the proxy and check who serves it, before any byte is sent.
fn proxy(channel: &str, owner: &Principal) -> io::Result<Connection> {
    let server = connect(channel, CONNECT_LIMIT)
        .map_err(|error| io::Error::other(format!("vendor proxy: {}", detail(&error))))?;
    if serves(&server.peer.token, owner) {
        Ok(server)
    } else {
        Err(io::Error::other(
            "vendor proxy: the channel is served by another account or a container",
        ))
    }
}

/// Whether a server is the owner's account outside every container. Another worker is
/// the same account inside one.
pub(crate) fn serves(server: &TokenIdentity, owner: &Principal) -> bool {
    server.user == *owner && server.container.is_none()
}

/// Carry both directions between a channel and a TCP connection and pass on the end of
/// each one alone. The result counts the bytes from the channel and to the channel.
///
/// # Errors
///
/// The first failure of either direction, after both have ended.
pub fn relay(channel: Connection, mut stream: TcpStream) -> io::Result<(u64, u64)> {
    let Connection {
        mut incoming,
        mut outgoing,
        ..
    } = channel;
    let mut inbound = stream.try_clone()?;
    let sender = std::thread::spawn(move || {
        let sent = send(&mut incoming, &mut stream);
        let _shutdown = stream.shutdown(Shutdown::Write);
        sent
    });
    let received = receive(&mut inbound, &mut outgoing);
    drop(outgoing);
    if received.is_err() {
        // The sender would otherwise keep a stream whose answers go nowhere.
        let _shutdown = inbound.shutdown(Shutdown::Both);
    }
    let sent = sender
        .join()
        .map_err(|_| io::Error::other("relay sender panicked"))?;
    Ok((sent?, received?))
}

fn send(channel: &mut Incoming, stream: &mut TcpStream) -> io::Result<u64> {
    let mut buffer = [0; 8192];
    let mut total = 0;
    loop {
        let count = channel
            .read(&mut buffer, UNLIMITED)
            .map_err(io::Error::other)?;
        if count == 0 {
            return Ok(total);
        }
        stream.write_all(&buffer[..count])?;
        total += count as u64;
    }
}

fn receive(stream: &mut TcpStream, channel: &mut Outgoing) -> io::Result<u64> {
    let mut buffer = [0; 8192];
    let mut total = 0;
    loop {
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Ok(total);
        }
        channel
            .write_all(&buffer[..count], UNLIMITED)
            .map_err(io::Error::other)?;
        total += count as u64;
    }
}

/// The inherited environment with the proxy variables of the Unix plan in place of any
/// that were there. Windows compares the names without letter case.
fn worker_environment(
    inherited: Vec<(OsString, OsString)>,
    proxy: SocketAddr,
) -> Vec<(OsString, OsString)> {
    let address = format!("http://{proxy}");
    inherited
        .into_iter()
        .filter(|(name, _)| {
            !PROXY_VARIABLES
                .iter()
                .any(|proxy| name.eq_ignore_ascii_case(OsStr::new(proxy)))
        })
        .chain([
            ("HTTPS_PROXY".into(), address.clone().into()),
            ("HTTP_PROXY".into(), address.into()),
            ("NO_PROXY".into(), proxy.ip().to_string().into()),
        ])
        .collect()
}

/// Start the worker with this process's streams and own it to its end.
///
/// A status above 255 has no form here. It is named and becomes 1, because a shortened
/// one could read as success. A program or command line that no start accepts is refused
/// by name with status 2.
fn run_worker(
    program: &Path,
    arguments: Vec<OsString>,
    proxy: SocketAddr,
    forwarding: JoinHandle<io::Error>,
) -> Result<u8, LaneError> {
    let stop = StopSignal::from_environment().map_err(failure)?;
    let mut start = inherited_record(program, arguments, stop.is_some())
        .map_err(|reason| LaneError::operation("box-init", reason))?;
    start.environment = worker_environment(start.environment, proxy);
    let worker = spawn(start).map_err(|error| {
        missing_property(&error, program, "the operand PROGRAM")
            .map_or_else(|| failure(error), |property| refused(COMMAND, &property))
    })?;
    let mut pending = stop.as_ref();
    loop {
        if let Wait::Exited(status) = worker.wait(Some(POLL)).map_err(failure)? {
            return Ok(u8::try_from(status).unwrap_or_else(|_| {
                record(format_args!("exit status {status} exceeds 255"));
                1
            }));
        }
        if forwarding.is_finished() {
            // Leaving drops the unit, which ends the worker and its descendants.
            let reason = forwarding
                .join()
                .map_or_else(|_| "panicked".to_owned(), |error| error.to_string());
            return Err(LaneError::operation(
                "box-init",
                format!("proxy forwarding ended: {reason}"),
            ));
        }
        if let Some(signal) = pending
            && signal.wait(Duration::ZERO).map_err(failure)?
        {
            worker.request_stop().map_err(failure)?;
            pending = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::path::{Path, PathBuf};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use superloop_cli_common::platform::access::{AccessEntry, AccessPolicy, Reach, Rights};
    use superloop_cli_common::platform::channel::{ChannelError, Listener, connect, listen};
    use superloop_cli_common::platform::confine::{
        ConfineError, ConfinedUnit, Confinement, Network, PathGrant, ensure_profile,
        remove_profile, start_confined,
    };
    use superloop_cli_common::platform::identity::{Principal, Role, TokenIdentity};
    use superloop_cli_common::platform::unit::{
        Limits, Priority, StartRecord, StopRequest, StopSignal, Stream, Wait, spawn,
    };

    use super::{
        PROXY_VARIABLES, check_runtime, command, enter, forward, run_worker, serves,
        worker_environment,
    };
    use crate::engine::run_profile;
    use crate::engine_gate::proxy_channel;
    use crate::pinned::fixtures::folder;
    use crate::program_start::inherited_record;

    const LONG: Duration = Duration::from_secs(20);
    /// Run name and runtime folder that the measurement passes to its child.
    const RUN: &str = "SUPERLOOP_TEST_BOX_RUN";
    const RUNTIME: &str = "SUPERLOOP_TEST_BOX_RUNTIME";
    /// Run and listener of the first container that the second one tries to reach.
    const FOREIGN_RUN: &str = "SUPERLOOP_TEST_BOX_FOREIGN_RUN";
    const FOREIGN_ADDRESS: &str = "SUPERLOOP_TEST_BOX_FOREIGN_ADDRESS";
    /// Line start by which the measured child names its listener.
    const ADDRESS: &str = "address=";
    /// File that the worker of the stop test writes once it waits.
    const WAITING: &str = "SUPERLOOP_TEST_BOX_WAITING";

    fn owner() -> Principal {
        Principal::current().expect("own identity")
    }

    /// A container identity that the test derives and never creates.
    fn worker(run: &str) -> Principal {
        Principal::for_role("fixture", Role::Run(run)).expect("derived identity")
    }

    fn inside(container: Option<Principal>) -> TokenIdentity {
        TokenIdentity {
            user: owner(),
            container,
            groups: Vec::new(),
        }
    }

    /// A folder with the rule that the home gives to a folder of the worker.
    fn runtime(root: &Path, name: &str, run: &Principal) -> PathBuf {
        let rule = AccessPolicy::owner_and_writer(owner(), run.clone()).for_subtree();
        folder(root, name, &rule)
    }

    fn operands(run: &str, runtime: &Path) -> Vec<OsString> {
        vec![
            "fixture".into(),
            run.into(),
            runtime.into(),
            r"C:\fixture\absent.exe".into(),
        ]
    }

    /// ´test:unit:windows-box-entry-refuses-a-start-outside-its-container´
    #[test]
    fn windows_box_entry_refuses_a_start_outside_its_container() {
        let fixture = tempfile::tempdir().expect("fixture");
        let folder = runtime(fixture.path(), "runtime", &worker("one"));
        let words = operands("one", &folder);
        // The test process itself runs in no container.
        for refused in [
            command(&words),
            enter(&inside(None), &words),
            enter(&inside(Some(worker("two"))), &words),
        ] {
            let error = refused.expect_err("foreign identity");
            assert_eq!(
                (error.status, error.kind),
                (2, "identity-strength-insufficient")
            );
        }
        // The same call inside the run's container passes every check, and the
        // unmeasured way to the proxy is refused before the absent program is read.
        let error = enter(&inside(Some(worker("one"))), &words).expect_err("unmeasured");
        assert_eq!((error.status, error.kind), (2, "unmeasured-combination"));
    }

    /// ´test:unit:windows-box-entry-checks-its-operands-first´
    #[test]
    fn windows_box_entry_checks_its_operands_first() {
        let words = operands("one", Path::new(r"C:\fixture\absent"));
        for length in 0..words.len() {
            let error = command(&words[..length]).expect_err("missing operand");
            assert_eq!((error.status, error.kind), (2, "usage"), "{length}");
        }
        let error = command(&operands("One", Path::new("unused"))).expect_err("unfit run");
        assert_eq!((error.status, error.kind), (2, "name-not-representable"));
    }

    /// ´test:unit:windows-box-entry-refuses-a-used-or-foreign-runtime-folder´
    #[test]
    fn windows_box_entry_refuses_a_used_or_foreign_runtime_folder() {
        let fixture = tempfile::tempdir().expect("fixture");
        let run = worker("one");
        let used = runtime(fixture.path(), "used", &run);
        check_runtime(&used, &owner(), &run).expect("empty folder of the run");
        std::fs::write(used.join("left"), b"").expect("leftover");
        let entry = |principal, rights| AccessEntry {
            principal,
            rights,
            reach: Reach::Subtree,
        };
        let own = AccessPolicy::owner_only(owner()).for_subtree();
        let with = |rule: &AccessPolicy, added| rule.clone().with_entry(added).expect("rule");
        // Each of these rules leaves the replacement to the owner and the run alone.
        let shared = with(
            &with(&own, entry(run.clone(), Rights::Modify)),
            entry(worker("two"), Rights::Read),
        );
        let owning = with(&own, entry(run.clone(), Rights::Full));
        let partial = with(&own, entry(run.clone(), Rights::Populate));
        for (name, rule) in [
            ("private", &own),
            ("shared", &shared),
            ("owning", &owning),
            ("partial", &partial),
        ] {
            folder(fixture.path(), name, rule);
        }
        let file = fixture.path().join("file");
        std::fs::write(&file, b"").expect("file");
        for (path, reason) in [
            (used, "it is not empty"),
            (
                runtime(fixture.path(), "foreign", &worker("two")),
                "access-policy-mismatch",
            ),
            (fixture.path().join("private"), "access-policy-mismatch"),
            (fixture.path().join("shared"), "access-policy-mismatch"),
            (fixture.path().join("owning"), "access-policy-mismatch"),
            (fixture.path().join("partial"), "access-policy-mismatch"),
            (fixture.path().join("absent"), "no object has this name"),
            (file, "file where a directory"),
            (PathBuf::from("relative"), "path form"),
        ] {
            let error = check_runtime(&path, &owner(), &run).expect_err(reason);
            assert_eq!((error.status, error.kind), (2, "runtime-directory"));
            assert!(error.detail.contains(reason), "{error}");
        }
    }

    /// ´test:unit:windows-box-entry-trusts-the-owner-outside-containers-only´
    #[test]
    fn windows_box_entry_trusts_the_owner_outside_containers_only() {
        let system = Principal::system().expect("other account");
        assert!(serves(&inside(None), &owner()));
        assert!(!serves(&inside(Some(worker("one"))), &owner()));
        assert!(!serves(&inside(None), &system));
    }

    /// A channel name that no other test and no parallel run uses.
    fn unique(label: &str) -> String {
        format!("superloop-box-test-{}-{label}", std::process::id())
    }

    /// Accept one connection as the proxy, read it to its end and answer. `None` stands
    /// for a client that left before it was attested.
    fn answer(listener: &Listener, limit: Duration) -> Result<Option<String>, ChannelError> {
        let mut client = match listener.accept(limit) {
            Ok(client) => client,
            Err(ChannelError::PeerNotAttested(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        let mut buffer = [0; 64];
        loop {
            match client.incoming.read(&mut buffer, LONG)? {
                0 => break,
                count => bytes.extend_from_slice(&buffer[..count]),
            }
        }
        // A client that only tried the channel does not wait for the answer.
        let _sent = client.outgoing.write_all(b"reply", LONG);
        Ok(Some(String::from_utf8(bytes).expect("UTF-8 request")))
    }

    /// Send a request, end that direction alone and read the answer to its end.
    fn ask(address: SocketAddr) -> io::Result<String> {
        let mut client = TcpStream::connect_timeout(&address, LONG)?;
        client.set_read_timeout(Some(LONG))?;
        client.write_all(b"request")?;
        client.shutdown(Shutdown::Write)?;
        let mut text = String::new();
        client.read_to_string(&mut text)?;
        Ok(text)
    }

    /// The stand-in answers only after the end of the request, so the reply shows that
    /// one direction ended while the other stayed open. A connection without a proxy
    /// ends alone, and the next one is served.
    ///
    /// ´test:unit:windows-box-entry-forwards-both-directions-and-survives-a-missing-proxy´
    #[test]
    fn windows_box_entry_forwards_both_directions_and_survives_a_missing_proxy() {
        let name = unique("forward");
        let (address, forwarding) = forward(name.clone(), owner()).expect("forwarding");
        assert!(address.ip().is_loopback() && address.port() != 0);
        assert_ne!(ask(address).ok().as_deref(), Some("reply"));
        let listener = listen(&name, &[]).expect("stand-in proxy");
        let client = std::thread::spawn(move || ask(address));
        assert_eq!(
            answer(&listener, LONG).expect("request").as_deref(),
            Some("request")
        );
        assert_eq!(client.join().expect("client").expect("answer"), "reply");
        assert!(!forwarding.is_finished());
    }

    /// The stand-in belongs to this account, and the forwarding expects another one.
    ///
    /// ´test:unit:windows-box-entry-sends-nothing-to-a-foreign-proxy´
    #[test]
    fn windows_box_entry_sends_nothing_to_a_foreign_proxy() {
        let name = unique("foreign");
        let listener = listen(&name, &[]).expect("stand-in proxy");
        let expected = Principal::system().expect("other account");
        let (address, _forwarding) = forward(name, expected).expect("forwarding");
        let client = std::thread::spawn(move || ask(address));
        let received = answer(&listener, LONG).expect("connection");
        assert_eq!(received.unwrap_or_default(), "");
        assert_ne!(
            client.join().expect("client").ok().as_deref(),
            Some("reply")
        );
    }

    /// ´test:unit:windows-box-entry-replaces-inherited-proxy-variables´
    #[test]
    fn windows_box_entry_replaces_inherited_proxy_variables() {
        let pair = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
        let address = SocketAddr::from(([127, 0, 0, 1], 4321));
        assert_eq!(
            worker_environment(
                vec![
                    pair("https_proxy", "http://192.0.2.1:1"),
                    pair("SystemRoot", r"C:\Windows"),
                    pair("No_Proxy", "*"),
                    pair("ALL_PROXY", "http://192.0.2.1:1"),
                ],
                address
            ),
            [
                pair("SystemRoot", r"C:\Windows"),
                pair("HTTPS_PROXY", "http://127.0.0.1:4321"),
                pair("HTTP_PROXY", "http://127.0.0.1:4321"),
                pair("NO_PROXY", "127.0.0.1"),
            ]
        );
    }

    /// Run `cmd /c` with these words as the worker.
    fn run_command(
        words: &[&str],
        forwarding: JoinHandle<io::Error>,
    ) -> Result<u8, crate::error::LaneError> {
        let system = std::env::var_os("SystemRoot").expect("system root");
        run_worker(
            &Path::new(&system).join(r"System32\cmd.exe"),
            ["/d", "/c"].iter().chain(words).map(Into::into).collect(),
            SocketAddr::from(([127, 0, 0, 1], 9)),
            forwarding,
        )
    }

    /// ´test:unit:windows-box-entry-ends-with-the-status-of-its-worker´
    #[test]
    fn windows_box_entry_ends_with_the_status_of_its_worker() {
        for (status, expected) in [("0", 0), ("7", 7), ("256", 1)] {
            let (_, forwarding) = forward(unique("status"), owner()).expect("forwarding");
            assert_eq!(
                run_command(&["exit", status], forwarding).expect("ended worker"),
                expected
            );
        }
    }

    /// The worker's status depends on the variable, so it shows what the worker received.
    ///
    /// ´test:unit:windows-box-entry-worker-receives-the-proxy-address´
    #[test]
    fn windows_box_entry_worker_receives_the_proxy_address() {
        let (_, forwarding) = forward(unique("variable"), owner()).expect("forwarding");
        let words = ["if", "%HTTPS_PROXY%==http://127.0.0.1:9", "exit", "7"];
        assert_eq!(run_command(&words, forwarding).expect("ended worker"), 7);
    }

    /// ´test:unit:windows-box-entry-refuses-a-program-that-no-start-accepts´
    #[test]
    fn windows_box_entry_refuses_a_program_that_no_start_accepts() {
        let fixture = tempfile::tempdir().expect("fixture");
        let script = fixture.path().join("worker.cmd");
        std::fs::write(&script, b"exit 0").expect("script");
        let image = std::env::current_exe().expect("test program");
        for (program, argument, reason) in [
            (Path::new("worker.exe"), "", "is not absolute"),
            (&script, "", "needs a command interpreter"),
            (fixture.path(), "", "is a directory"),
            (&image, "\0", "an argument contains NUL"),
        ] {
            let (address, forwarding) = forward(unique("refused"), owner()).expect("forwarding");
            let error = run_worker(program, vec![argument.into()], address, forwarding)
                .expect_err("unfit start");
            assert_eq!((error.status, error.kind), (2, "host-unsupported"));
            assert!(error.detail.starts_with("_box-init requires "), "{error}");
            assert!(error.detail.contains(reason), "{error}");
        }
    }

    /// The worker and its descendant hold a file open for a minute. The forwarding ends
    /// once the file exists, and only the end of both lets it open without sharing.
    ///
    /// ´test:unit:windows-box-entry-ends-its-worker-when-the-forwarding-ends´
    #[test]
    fn windows_box_entry_ends_its_worker_when_the_forwarding_ends() {
        let fixture = tempfile::tempdir().expect("fixture");
        let held = fixture.path().join("held");
        let seen = held.clone();
        let ended = std::thread::spawn(move || {
            let begun = Instant::now();
            while !seen.exists() && begun.elapsed() < LONG {
                std::thread::sleep(Duration::from_millis(20));
            }
            io::Error::other("listener lost")
        });
        let path = held.to_str().expect("UTF-8 path");
        let error = run_command(&["ping", "-n", "60", "127.0.0.1", ">", path], ended)
            .expect_err("worker without its proxy");
        assert_eq!((error.status, error.kind), (1, "box-init"));
        assert_eq!(error.detail, "proxy forwarding ended: listener lost");
        assert!(held.exists(), "the worker never ran");
        let returned = Instant::now();
        while let Err(error) = File::options().write(true).share_mode(0).open(&held) {
            assert!(returned.elapsed() < LONG, "the worker still runs: {error}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Child side of the stop test. The first process serves as the entry. The second
    /// one is its worker and ends well only after a stop request.
    ///
    /// ´test:unit:windows-box-entry-stop-child´
    #[test]
    #[ignore = "the stop test of this module starts it"]
    fn windows_box_entry_stop_child() {
        let Some(waiting) = std::env::var_os(WAITING) else {
            return;
        };
        if std::env::var_os("HTTPS_PROXY").is_some() {
            let stop = StopSignal::from_environment()
                .expect("stop event")
                .expect("stop event of the worker");
            std::fs::write(waiting, b"").expect("mark");
            assert!(stop.wait(LONG).expect("wait"), "no stop request arrived");
            return;
        }
        let (address, forwarding) = forward(unique("stop"), owner()).expect("forwarding");
        let program = std::env::current_exe().expect("test program");
        let arguments = child_arguments("windows_box_entry_stop_child");
        let status = run_worker(&program, arguments, address, forwarding);
        assert_eq!(status.expect("ended worker"), 0);
    }

    /// ´test:unit:windows-box-entry-passes-a-stop-request-to-its-worker´
    #[test]
    fn windows_box_entry_passes_a_stop_request_to_its_worker() {
        let fixture = tempfile::tempdir().expect("fixture");
        let waiting = fixture.path().join("waiting");
        let program = std::env::current_exe().expect("test program");
        let arguments = child_arguments("windows_box_entry_stop_child");
        let mut start = inherited_record(&program, arguments, true).expect("start record");
        start.stdout = Stream::Null;
        start.environment.retain(|(name, _)| {
            !PROXY_VARIABLES
                .iter()
                .any(|proxy| name.eq_ignore_ascii_case(proxy))
        });
        start
            .environment
            .push((WAITING.into(), waiting.clone().into()));
        let entry = spawn(start).expect("entry process");
        let begun = Instant::now();
        while !waiting.exists() {
            assert!(begun.elapsed() < LONG, "the worker never waited");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            entry.wait(Some(Duration::ZERO)).expect("running entry"),
            Wait::DeadlineReached
        );
        assert_eq!(entry.request_stop().expect("stop"), StopRequest::EventSet);
        assert_eq!(
            entry.wait(Some(LONG)).expect("ended entry"),
            Wait::Exited(0)
        );
    }

    /// The arguments that make this test program run one ignored test of this module alone.
    fn child_arguments(test: &str) -> Vec<OsString> {
        let (_, module) = module_path!().split_once("::").expect("crate prefix");
        vec![
            format!("{module}::{test}").into(),
            "--exact".into(),
            "--ignored".into(),
            "--nocapture".into(),
        ]
    }

    /// Write one result of a measured child on a line of its own.
    fn report(name: &str, result: Result<(), String>) {
        let text = result.map_or_else(|reason| reason, |()| "passed".to_owned());
        writeln!(io::stdout(), "\n{name}={text}").expect("report");
    }

    /// Child side of the measurement. The first process reports its container, its
    /// runtime folder and the channel, and starts itself again behind the forwarding.
    /// The second one reports the way over the loopback address.
    ///
    /// ´test:unit:windows-box-entry-measured-child´
    #[test]
    #[ignore = "the measurement of this module starts it inside a container"]
    fn windows_box_entry_measured_child() {
        let (Some(run), Some(folder)) = (std::env::var_os(RUN), std::env::var_os(RUNTIME)) else {
            return;
        };
        if let Some(proxy) = std::env::var_os("HTTPS_PROXY") {
            let proxy = proxy.to_str().and_then(|text| text.strip_prefix("http://"));
            let address = proxy.expect("proxy address").parse().expect("address");
            report(
                "loopback",
                match ask(address) {
                    Ok(text) if text == "reply" => Ok(()),
                    Ok(text) => Err(format!("connected, answer {text:?}")),
                    Err(error) => Err(error.to_string()),
                },
            );
            return;
        }
        let run = run.to_str().expect("run name");
        let own = TokenIdentity::current().expect("own token");
        report(
            "container",
            if own.container == Some(worker(run)) {
                Ok(())
            } else {
                Err("another identity".to_owned())
            },
        );
        report(
            "runtime",
            check_runtime(Path::new(&folder), &own.user, &worker(run))
                .map_err(|error| error.to_string()),
        );
        let channel = proxy_channel(&run_profile("fixture", run).expect("profile"));
        report(
            "channel",
            connect(&channel, LONG)
                .map(drop)
                .map_err(|error| error.to_string()),
        );
        let (address, forwarding) = forward(channel, own.user).expect("listener in a container");
        writeln!(io::stdout(), "\n{ADDRESS}{address}").expect("report");
        // The listener stays while the measuring process tries it from outside.
        let _end = io::stdin().read(&mut [0]).expect("end of the outside try");
        let program = std::env::current_exe().expect("test program");
        let arguments = child_arguments("windows_box_entry_measured_child");
        let status = run_worker(&program, arguments, address, forwarding);
        report(
            "worker",
            match status {
                Ok(0) => Ok(()),
                Ok(status) => Err(format!("status {status}")),
                Err(error) => Err(error.to_string()),
            },
        );
    }

    /// Child side of the measurement between two containers. It first reaches a channel and a
    /// listener of its own, so that the refusals of the foreign ones are no failure of the
    /// container itself.
    ///
    /// ´test:unit:windows-box-entry-foreign-child´
    #[test]
    #[ignore = "the measurement between two containers starts it inside the second one"]
    fn windows_box_entry_foreign_child() {
        let variable = |name| std::env::var(name).ok();
        let (Some(run), Some(foreign), Some(address)) = (
            variable(RUN),
            variable(FOREIGN_RUN),
            variable(FOREIGN_ADDRESS),
        ) else {
            return;
        };
        let own = TokenIdentity::current().expect("own token");
        report(
            "container",
            if own.container == Some(worker(&run)) {
                Ok(())
            } else {
                Err("another identity".to_owned())
            },
        );
        let channel = |run: &str| {
            let profile = run_profile("fixture", run).expect("profile");
            connect(&proxy_channel(&profile), LONG / 4).map(drop)
        };
        report(
            "own channel",
            channel(&run).map_err(|error| error.to_string()),
        );
        let own_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("own listener");
        let reach = |address: SocketAddr| TcpStream::connect_timeout(&address, LONG / 4).map(drop);
        report(
            "own loopback",
            reach(own_listener.local_addr().expect("own address"))
                .map_err(|error| error.to_string()),
        );
        // Only the refusal by the channel's rule counts. An absent channel shows nothing.
        report(
            "foreign channel closed",
            match channel(&foreign) {
                Err(ChannelError::Denied) => Ok(()),
                Ok(()) => Err("reached".to_owned()),
                Err(error) => Err(format!("not measured: {error}")),
            },
        );
        // A blocked connection can end by its limit or by a refusal.
        report(
            "foreign loopback closed",
            match reach(address.parse().expect("foreign address")) {
                Err(_) => Ok(()),
                Ok(()) => Err("reached".to_owned()),
            },
        );
    }

    /// Start one ignored test of this module in a container without a network capability.
    /// It reads the fixture's folder and the program and has the further grants.
    fn start_inside(
        program: &Path,
        test: &str,
        profile: &str,
        mut environment: Vec<(OsString, OsString)>,
        mut grants: Vec<PathGrant>,
    ) -> Result<ConfinedUnit, ConfineError> {
        let root = program.parent().expect("fixture");
        environment.push((
            "SystemRoot".into(),
            std::env::var_os("SystemRoot").expect("system root"),
        ));
        grants.extend([root, program].map(|path| PathGrant {
            path: path.to_owned(),
            rights: Rights::Read,
            reach: Reach::Object,
        }));
        start_confined(
            StartRecord {
                program: program.to_owned(),
                arguments: child_arguments(test),
                environment,
                directory: root.to_owned(),
                inherited: Vec::new(),
                stdin: Stream::Pipe,
                stdout: Stream::Pipe,
                stderr: Stream::Null,
                priority: Priority::Normal,
                limits: Limits::default(),
                stop_event: false,
                name: None,
            },
            &Confinement {
                profile: profile.to_owned(),
                network: Network::None,
                grants,
            },
        )
    }

    /// Collect the output of the measured child and let `attempt` try its listener from
    /// outside the container. The child waits for the end of its input.
    fn read_child<T>(
        output: File,
        mut input: Option<File>,
        attempt: impl FnOnce(SocketAddr) -> T,
    ) -> (Option<T>, String) {
        let mut text = String::new();
        let mut attempt = Some(attempt);
        let mut outside = None;
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            if let Some(address) = line.strip_prefix(ADDRESS)
                && let Some(attempt) = attempt.take()
            {
                outside = Some(attempt(address.parse().expect("address")));
                drop(input.take());
            }
            text.push_str(&line);
            text.push('\n');
        }
        (outside, text)
    }

    /// Run the measured child in the container of `run`, serve its channel, and require
    /// that it reaches both this channel and its own listener. Return what `attempt` found
    /// at the listener. The later pass over the loopback address shows that the listener
    /// was there meanwhile.
    fn measure<T: std::fmt::Debug + Send + 'static>(
        program: &Path,
        run: &str,
        attempt: impl FnOnce(SocketAddr) -> T + Send + 'static,
    ) -> T {
        let profile = run_profile("fixture", run).expect("profile name");
        let rule = AccessPolicy::owner_only(owner()).for_subtree();
        let folder = folder(program.parent().expect("fixture"), "runtime", &rule);
        let listener = listen(&proxy_channel(&profile), &[worker(run)]).expect("stand-in proxy");
        ensure_profile(&profile).expect("profile");
        let started = start_inside(
            program,
            "windows_box_entry_measured_child",
            &profile,
            vec![
                (RUN.into(), run.into()),
                (RUNTIME.into(), folder.clone().into()),
            ],
            vec![PathGrant {
                path: folder,
                rights: Rights::Modify,
                reach: Reach::Subtree,
            }],
        );
        // Nothing before the removal of the profile ends the test.
        let measured = started.map(|mut started| {
            let output = started.unit.stdout.take().expect("piped output");
            let input = started.unit.stdin.take();
            let reader = std::thread::spawn(move || read_child(output, input, attempt));
            let begun = Instant::now();
            let mut last = Ok(None);
            while begun.elapsed() < LONG * 6
                && matches!(
                    started.unit.wait(Some(Duration::ZERO)),
                    Ok(Wait::DeadlineReached)
                )
            {
                match answer(&listener, Duration::from_millis(100)) {
                    Err(ChannelError::Timeout(_)) => {}
                    other => last = other,
                }
            }
            (started.end(), reader.join(), last)
        });
        let removed = remove_profile(&profile);
        let (ended, output, last) = measured.expect("confined start");
        ended.expect("ended");
        removed.expect("removed");
        let (outside, output) = output.expect("reader");
        for name in ["container", "runtime", "channel", "loopback", "worker"] {
            assert!(
                output.contains(&format!("\n{name}=passed")),
                "{name}; proxy {last:?}; outside {outside:?}: {output}"
            );
        }
        outside.expect("address of the listener")
    }

    /// A copy of this test program in a folder that the test removes.
    fn program_copy() -> (tempfile::TempDir, PathBuf) {
        let fixture = tempfile::tempdir().expect("fixture");
        let program = fixture.path().join("program.exe");
        std::fs::copy(std::env::current_exe().expect("test program"), &program).expect("program");
        (fixture, program)
    }

    /// The measurement on which [`super::MEASURED`] depends: a container without a
    /// network capability reaches the channel of this process and, from a second process
    /// inside, its own loopback address, while this process outside cannot reach the
    /// listener there. A failure lists every result.
    ///
    /// ´test:unit:windows-box-entry-container-reaches-its-proxy´
    #[test]
    #[ignore = "creates a container profile in the user's account"]
    fn windows_box_entry_container_reaches_its_proxy() {
        let (_fixture, program) = program_copy();
        let run = format!("box-{}", std::process::id());
        let outside = measure(&program, &run, |address| {
            TcpStream::connect_timeout(&address, LONG / 4).map(drop)
        });
        assert!(
            outside.is_err(),
            "a process outside reached the listener: {outside:?}"
        );
    }

    /// Run the foreign child in the container of `run` against the channel and the listener
    /// of another run, and return its report. The profile is removed on every way out.
    fn try_from_another_container(
        program: &Path,
        run: &str,
        foreign: &str,
        address: SocketAddr,
    ) -> Result<String, String> {
        let profile = run_profile("fixture", run).map_err(|error| error.to_string())?;
        // The waiting ends of the listener take the child's connection to its own channel.
        let _own_channel = listen(&proxy_channel(&profile), &[worker(run)])
            .map_err(|error| format!("own channel: {error}"))?;
        ensure_profile(&profile).map_err(|error| error.to_string())?;
        let started = start_inside(
            program,
            "windows_box_entry_foreign_child",
            &profile,
            vec![
                (RUN.into(), run.into()),
                (FOREIGN_RUN.into(), foreign.into()),
                (FOREIGN_ADDRESS.into(), address.to_string().into()),
            ],
            Vec::new(),
        );
        let measured = started.map(|mut started| {
            let output = started.unit.stdout.take();
            let reader = std::thread::spawn(move || {
                let mut bytes = Vec::new();
                let read = output.map(|mut output| output.read_to_end(&mut bytes));
                (read, String::from_utf8_lossy(&bytes).into_owned())
            });
            let waited = started.unit.wait(Some(LONG * 3));
            (waited, started.end(), reader.join())
        });
        let removed = remove_profile(&profile);
        let (waited, ended, output) = measured.map_err(|error| format!("start: {error:?}"))?;
        ended.map_err(|error| format!("end: {error}"))?;
        removed.map_err(|error| format!("removal: {error}"))?;
        let (read, text) = output.map_err(|_| "reader panicked".to_owned())?;
        match (waited, read) {
            (Ok(Wait::Exited(0)), Some(Ok(_))) => Ok(text),
            other => Err(format!("{other:?}: {text}")),
        }
    }

    /// The part of the measurement for another container of the same account: it reaches
    /// neither the listener nor the channel of the first one, although it reaches its own.
    /// Processes of other accounts stay unmeasured.
    ///
    /// ´test:unit:windows-box-entry-stays-closed-to-another-container´
    #[test]
    #[ignore = "creates container profiles in the user's account"]
    fn windows_box_entry_stays_closed_to_another_container() {
        let (_fixture, program) = program_copy();
        let run = format!("first-{}", std::process::id());
        let other = format!("second-{}", std::process::id());
        let (second_program, first) = (program.clone(), run.clone());
        let found = measure(&program, &run, move |address| {
            try_from_another_container(&second_program, &other, &first, address)
        });
        let output = found.expect("measured second container");
        for name in [
            "container",
            "own channel",
            "own loopback",
            "foreign channel closed",
            "foreign loopback closed",
        ] {
            assert!(
                output.contains(&format!("\n{name}=passed")),
                "{name}: {output}"
            );
        }
    }
}
