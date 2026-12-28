//! Vendor proxy of one run over an attested channel.
//!
//! The admitted requests, hosts and addresses are those of the Unix form. The
//! kernel's container identity of the client takes the place of the socket's group
//! mode. The owner's account can open the channel too, so every client is compared
//! with the run's container before any of its bytes are read.
//!
//! The proxy filters what reaches it. It does not keep a worker off other network
//! paths, and its ready line refuses that statement.

use std::ffi::{OsStr, OsString};
use std::io;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use superloop_cli_common::platform::access::{AccessError, AccessPolicy};
use superloop_cli_common::platform::channel::{
    ChannelError, Connection, Incoming, Listener, Outgoing, listen,
};
use superloop_cli_common::platform::dir::{Access, Dir, DirError, Kind};
use superloop_cli_common::platform::identity::{
    IdentityError, Principal, Role, Strength, TokenIdentity, owner_and_host, profile_name,
    require_strength,
};
use superloop_cli_common::platform::publish::{Existing, publish, repeat_while_busy, stage};
use superloop_cli_common::platform::unit::StopSignal;
use superloop_lane::box_entry::relay;
use superloop_lane::error::LaneError;
use superloop_lane::host_refusal;
use superloop_lane::pinned::hold_trusted;
use superloop_lane::vendor_net::admitted_host;

use super::{NEXT_OBSERVATION_FILE, Observation, connect_host, record, resolve};

const COMMAND: &str = "vendor-proxy";
/// Limit of each header read, of a refusal, of the upstream connection and of the wait for
/// a held evidence file, behind which the clients of the run wait.
const STEP_LIMIT: Duration = Duration::from_secs(10);
/// Time between two looks at the supervisor's stop event.
const STOP_POLL: Duration = Duration::from_millis(500);
const MAX_CONNECTIONS: usize = 64;
const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\n\r\n";

/// One checked command line.
#[derive(Debug)]
struct Invocation {
    loop_name: String,
    run: String,
    hosts: Vec<String>,
    /// Present in the observing form, which has no host list.
    observed_file: Option<PathBuf>,
}

/// What all connections share.
struct Proxy {
    hosts: Vec<String>,
    observation: Option<Mutex<Observation>>,
    active: AtomicUsize,
}

/// Answer the process's command line.
pub fn run() -> ExitCode {
    let served = std::env::args_os()
        .skip(1)
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|word| usage(format!("{} is not Unicode text", word.display())))
        .and_then(|args| parameters(&args))
        .and_then(|invocation| serve(&invocation));
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            record(format_args!("{error}"));
            ExitCode::from(error.status)
        }
    }
}

fn usage(detail: impl Into<String>) -> LaneError {
    LaneError::input("usage", detail)
}

fn failure(error: impl std::fmt::Display) -> LaneError {
    LaneError::operation("proxy-fail", error.to_string())
}

/// Keep the named identity refusals; an unreadable identity stays a host failure.
fn identity_refusal(error: &IdentityError) -> LaneError {
    match error {
        IdentityError::RoleName => LaneError::input(
            "name-not-representable",
            "loop and run do not fit one container profile name",
        ),
        IdentityError::StrengthInsufficient {
            accepted, actual, ..
        } => LaneError::input(
            "identity-strength-insufficient",
            format!("{COMMAND} accepts {accepted:?}, found {actual:?}"),
        ),
        other => failure(other),
    }
}

fn parameters(args: &[String]) -> Result<Invocation, LaneError> {
    let mut loop_name = None;
    let mut run = None;
    let mut hosts = Vec::new();
    let mut observed_file = None;
    let mut words = args.iter();
    while let Some(option) = words.next() {
        if matches!(
            option.as_str(),
            "--socket"
                | "--group"
                | "--owner-home"
                | "--verified-socket-dir-fd"
                | "--verified-runs-root-fd"
        ) {
            return Err(host_refusal::refused(
                &format!("{COMMAND} {option}"),
                "a Unix socket below an inherited directory descriptor",
            ));
        }
        let value = words
            .next()
            .ok_or_else(|| usage(format!("{option:?} needs a value")))?;
        match option.as_str() {
            "--loop" if loop_name.is_none() => loop_name = Some(value.clone()),
            "--run" if run.is_none() => run = Some(value.clone()),
            "--host" if !hosts.contains(value) => hosts.push(value.clone()),
            "--observed-file" if observed_file.is_none() => {
                observed_file = Some(PathBuf::from(value));
            }
            _ => return Err(usage(format!("unexpected or repeated option {option:?}"))),
        }
    }
    let run = run.ok_or_else(|| usage("--run is absent"))?;
    if observed_file.is_some() != hosts.is_empty() {
        return Err(usage(
            "enforcing needs hosts, and observing needs an evidence file and no hosts",
        ));
    }
    let evidence = format!(".observed-{run}.txt");
    if observed_file
        .as_deref()
        .is_some_and(|path| path.file_name() != Some(OsStr::new(&evidence)))
    {
        return Err(usage(format!("the evidence file must be named {evidence}")));
    }
    Ok(Invocation {
        loop_name: loop_name.ok_or_else(|| usage("--loop is absent"))?,
        run,
        hosts,
        observed_file,
    })
}

/// The channel of one run. The host-wide name is no secret: the access rule and the
/// comparison of each client protect it.
fn channel_name(loop_name: &str, run: &str) -> Result<String, IdentityError> {
    Ok(format!(
        "{}.proxy",
        profile_name(loop_name, Role::Run(run))?
    ))
}

/// Hold the runs root of the evidence file.
///
/// Mode 0700 of the Unix form becomes a rule that lets only the owner, `SYSTEM` and
/// administrators change the folder and every folder above it, so nobody else can put
/// another folder in its place. At the drive root the host's installer counts as well.
fn hold_runs(path: &Path) -> Result<Dir, LaneError> {
    let held = owner_and_host()
        .map_err(AccessError::from)
        .and_then(|trusted| {
            let folder = path.parent().ok_or(DirError::PathForm)?;
            hold_trusted(folder, &trusted, Access::Write).map_err(|(_, error)| error)
        });
    held.map_err(|error| match error {
        AccessError::UntrustedReplacer { .. }
        | AccessError::Dir(
            DirError::PathForm
            | DirError::StorageUnsupported(_)
            | DirError::LinkRefused(_)
            | DirError::NameRefused(_),
        ) => host_refusal::refused(
            "vendor-proxy --observed-file",
            "a link-free folder of a local NTFS drive that, like every folder above it, only its owner, SYSTEM and administrators can change",
        ),
        other => failure(other),
    })
}

impl Observation {
    /// Publish the record beneath the held runs root, readable by the owner alone.
    ///
    /// Write-through is requested; its survival of a power loss is not established.
    pub fn publish(&self) -> io::Result<()> {
        let bytes = self.content()?;
        let name = self
            .path
            .file_name()
            .ok_or_else(|| io::Error::other("observation name is absent"))?;
        let mut staged = name.to_owned();
        staged.push(format!(
            ".next-{}-{}",
            std::process::id(),
            NEXT_OBSERVATION_FILE.fetch_add(1, Ordering::Relaxed)
        ));
        let policy = AccessPolicy::owner_only(Principal::current().map_err(io::Error::other)?);
        stage(&self.runs, &staged, &bytes, &policy).map_err(io::Error::other)?;
        repeat_while_busy(STEP_LIMIT, || {
            publish(&self.runs, &staged, name, Existing::Replace, true)
        })
        .map_err(|error| {
            // The failed publication is the cause to report; the removal is cleanup.
            drop(self.runs.remove(&staged, Kind::File));
            io::Error::other(error)
        })?;
        Ok(())
    }
}

/// Serve one run until the supervisor's stop event.
fn serve(invocation: &Invocation) -> Result<(), LaneError> {
    let Invocation {
        loop_name,
        run,
        hosts,
        observed_file,
    } = invocation;
    let refused = |error| identity_refusal(&error);
    require_strength(COMMAND, &[Strength::Owner, Strength::Entry]).map_err(refused)?;
    let channel = channel_name(loop_name, run).map_err(refused)?;
    let owner = Principal::current().map_err(refused)?;
    let worker = Principal::for_role(loop_name, Role::Run(run)).map_err(refused)?;
    let observation = observed_file
        .as_ref()
        .map(|path| -> Result<_, LaneError> {
            Ok(Mutex::new(Observation {
                path: path.clone(),
                runs: hold_runs(path)?,
                run: run.clone(),
                hosts: std::collections::BTreeMap::new(),
            }))
        })
        .transpose()?;
    let stop = StopSignal::from_environment().map_err(failure)?;
    let listener = listen(&channel, std::slice::from_ref(&worker)).map_err(failure)?;
    // Only the server of the name writes, so a refused second one keeps the evidence.
    if let Some(state) = &observation {
        locked(state)
            .and_then(|state| state.publish())
            .map_err(failure)?;
    }
    record(format_args!(
        "{}",
        ready_line(&channel, hosts, observation.is_some())
    ));
    let proxy = Arc::new(Proxy {
        hosts: hosts.clone(),
        observation,
        active: AtomicUsize::new(0),
    });
    accept_clients(&listener, &owner, &worker, &proxy, || {
        stop.as_ref()
            .map_or(Ok(false), |stop| stop.wait(Duration::ZERO).map_err(failure))
    })
}

/// The ready line. It refuses the statement that the worker has no other way out,
/// because no container was measured to reach only this channel.
fn ready_line(channel: &str, hosts: &[String], observing: bool) -> String {
    format!(
        "proxy-ready channel={channel} peer=run-container hosts={} mode={} sole_egress=refused reason=unmeasured-combination",
        hosts.join(","),
        if observing {
            "observing-not-enforcing"
        } else {
            "filtering"
        }
    )
}

/// Whether a client is the owner's account inside the run's container.
fn admitted(client: &TokenIdentity, owner: &Principal, worker: &Principal) -> bool {
    client.user == *owner && client.container.as_ref() == Some(worker)
}

fn accept_clients(
    listener: &Listener,
    owner: &Principal,
    worker: &Principal,
    proxy: &Arc<Proxy>,
    stopped: impl Fn() -> Result<bool, LaneError>,
) -> Result<(), LaneError> {
    while !stopped()? {
        match listener.accept(STOP_POLL) {
            Ok(client) if admitted(&client.peer.token, owner, worker) => dispatch(client, proxy),
            Ok(mut client) => {
                record(format_args!("proxy-refuse reason=peer-not-the-run"));
                refuse(&mut client.outgoing, FORBIDDEN);
            }
            Err(ChannelError::Timeout(_)) => {}
            Err(error @ ChannelError::PeerNotAttested(_)) => {
                record(format_args!("proxy-refuse reason={error}"));
            }
            Err(error) => return Err(failure(error)),
        }
    }
    Ok(())
}

/// Handle an admitted client on its own thread, or refuse it above the limit.
fn dispatch(mut client: Connection, proxy: &Arc<Proxy>) {
    if proxy.active.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
        proxy.active.fetch_sub(1, Ordering::AcqRel);
        refuse(
            &mut client.outgoing,
            b"HTTP/1.1 503 Service Unavailable\r\n\r\n",
        );
        return;
    }
    let proxy = Arc::clone(proxy);
    std::thread::spawn(move || {
        let _handled = handle(client, &proxy);
        proxy.active.fetch_sub(1, Ordering::AcqRel);
    });
}

/// Send a refusal. A client that is gone already needs none.
fn refuse(client: &mut Outgoing, answer: &[u8]) {
    let _sent = client.write_all(answer, STEP_LIMIT);
}

/// Read the header byte by byte, because what follows it belongs to the tunnel.
fn request_host(client: &mut Incoming) -> io::Result<String> {
    let mut bytes = Vec::with_capacity(256);
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CONNECT header exceeds 8192 bytes",
            ));
        }
        let mut byte = [0_u8];
        if client
            .read(&mut byte, STEP_LIMIT)
            .map_err(io::Error::other)?
            == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "CONNECT header ended early",
            ));
        }
        bytes.push(byte[0]);
    }
    connect_host(&bytes)
}

fn locked(state: &Mutex<Observation>) -> io::Result<std::sync::MutexGuard<'_, Observation>> {
    state
        .lock()
        .map_err(|_| io::Error::other("observation lock poisoned"))
}

fn handle(mut client: Connection, proxy: &Proxy) -> io::Result<()> {
    let started = Instant::now();
    let host = match request_host(&mut client.incoming) {
        Ok(host) => host,
        Err(error) => {
            refuse(&mut client.outgoing, FORBIDDEN);
            record(format_args!(
                "proxy-refuse reason={error} wall_seconds={}",
                started.elapsed().as_secs_f64()
            ));
            return Err(error);
        }
    };
    if let Some(state) = &proxy.observation {
        locked(state)?.note(&host, false)?;
        record(format_args!(
            "proxy-observe attempted_host={host} port=443 connected=false enforcing=false"
        ));
    } else if !admitted_host(&proxy.hosts, &host) {
        refuse(&mut client.outgoing, FORBIDDEN);
        record(format_args!(
            "proxy-refuse host={host} reason=not-allowed wall_seconds={}",
            started.elapsed().as_secs_f64()
        ));
        return Ok(());
    }
    let address = match resolve(&host) {
        Ok(address) => address,
        Err(error) => {
            refuse(&mut client.outgoing, b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            record(format_args!(
                "proxy-refuse host={host} reason={error} wall_seconds={}",
                started.elapsed().as_secs_f64()
            ));
            return Err(error);
        }
    };
    let upstream = TcpStream::connect_timeout(&address, STEP_LIMIT)?;
    if let Some(state) = &proxy.observation {
        locked(state)?.note(&host, true)?;
        record(format_args!(
            "proxy-observe attempted_host={host} port=443 connected=true enforcing=false"
        ));
    }
    client
        .outgoing
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n", STEP_LIMIT)
        .map_err(io::Error::other)?;
    let (sent, received) = relay(client, upstream)?;
    if proxy.observation.is_none() {
        record(format_args!(
            "proxy-pass host={host} address={address} sent_bytes={sent} received_bytes={received} wall_seconds={}",
            started.elapsed().as_secs_f64()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsHandle as _;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use superloop_cli_common::platform::access::{AccessPolicy, create_dir_with, verify_exact};
    use superloop_cli_common::platform::channel::{Connection, Incoming, connect, listen};
    use superloop_cli_common::platform::dir::{Access, Dir};
    use superloop_cli_common::platform::identity::{Principal, Role, TokenIdentity};

    use super::{
        Invocation, MAX_CONNECTIONS, Observation, Proxy, accept_clients, admitted, channel_name,
        dispatch, handle, hold_runs, parameters, ready_line, relay, request_host, serve,
    };

    const LONG: Duration = Duration::from_secs(20);

    fn owner() -> Principal {
        Principal::current().expect("own identity")
    }

    /// A container identity that the test derives and never creates.
    fn worker(run: &str) -> Principal {
        Principal::for_role("fixture", Role::Run(run)).expect("derived identity")
    }

    /// A channel name that no other test and no parallel run uses.
    fn unique(label: &str) -> String {
        format!("superloop-proxy-test-{}-{label}", std::process::id())
    }

    /// The client's and the server's end of one connection.
    fn pair(label: &str) -> (Connection, Connection) {
        let name = unique(label);
        let listener = listen(&name, &[]).expect("server");
        let client = connect(&name, LONG).expect("client");
        let server = listener.accept(LONG).expect("accepted");
        (client, server)
    }

    fn proxy(active: usize) -> Arc<Proxy> {
        Arc::new(Proxy {
            hosts: vec!["api.example.com".to_owned()],
            observation: None,
            active: AtomicUsize::new(active),
        })
    }

    fn read_all(incoming: &mut Incoming) -> String {
        let mut text = Vec::new();
        let mut buffer = [0; 256];
        loop {
            let count = incoming.read(&mut buffer, LONG).expect("answer");
            if count == 0 {
                return String::from_utf8(text).expect("UTF-8 answer");
            }
            text.extend_from_slice(&buffer[..count]);
        }
    }

    fn words(text: &str) -> Vec<String> {
        text.split(' ').map(str::to_owned).collect()
    }

    /// ´test:unit:windows-proxy-operands-name-one-run-and-one-form´
    #[test]
    fn windows_proxy_operands_name_one_run_and_one_form() {
        let served = parameters(&words(
            "--loop alpha --run one --host a.example --host b.example",
        ))
        .expect("enforcing form");
        assert_eq!(served.hosts, ["a.example", "b.example"]);
        assert!(served.observed_file.is_none());
        let observing = r"--loop alpha --run one --observed-file C:\runs\.observed-one.txt";
        assert!(
            parameters(&words(observing))
                .expect("observing form")
                .observed_file
                .is_some()
        );
        for refused in [
            "--loop alpha --run one",
            "--loop alpha --host a.example",
            "--run one --host a.example",
            "--loop alpha --run one --host a.example --host a.example",
            "--loop alpha --run one --run two --host a.example",
            "--loop alpha --run one --host",
            "--loop alpha --run one --host a.example --observe one",
            r"--loop alpha --run one --host a.example --observed-file C:\runs\.observed-one.txt",
            r"--loop alpha --run one --observed-file C:\runs\.observed-two.txt",
        ] {
            let error = parameters(&words(refused)).expect_err(refused);
            assert_eq!((error.status, error.kind), (2, "usage"), "{refused}");
        }
        let line = parameters(&["--bad\noption".to_owned()])
            .expect_err("malformed option")
            .to_string();
        assert!(!line.contains('\n') && line.contains("\\n"), "{line}");
    }

    /// ´test:unit:windows-proxy-refuses-names-that-share-a-container´
    #[test]
    fn windows_proxy_refuses_names_that_share_a_container() {
        assert_eq!(
            channel_name("alpha", "one").expect("channel"),
            "superloop.alpha.run.one.proxy"
        );
        for run in ["One", "one.", r"..\one"] {
            let error = serve(&Invocation {
                loop_name: "fixture".to_owned(),
                run: run.to_owned(),
                hosts: vec!["api.example.com".to_owned()],
                observed_file: None,
            })
            .expect_err(run);
            assert_eq!((error.status, error.kind), (2, "name-not-representable"));
        }
    }

    /// ´test:unit:windows-proxy-ready-line-refuses-the-sole-egress-claim´
    #[test]
    fn windows_proxy_ready_line_refuses_the_sole_egress_claim() {
        let hosts = ["api.example.com".to_owned()];
        for (observing, mode) in [(false, "filtering"), (true, "observing-not-enforcing")] {
            let line = ready_line("channel", &hosts, observing);
            assert!(line.contains(&format!(" mode={mode} ")), "{line}");
            assert!(
                line.ends_with(" sole_egress=refused reason=unmeasured-combination"),
                "{line}"
            );
        }
    }

    /// Every refused target ends before a name is resolved, and the listed form passes
    /// the same reader.
    ///
    /// ´test:unit:windows-proxy-refuses-other-hosts-ports-addresses-and-methods´
    #[test]
    fn windows_proxy_refuses_other_hosts_ports_addresses_and_methods() {
        for (label, request) in [
            ("host", "CONNECT other.example.com:443 HTTP/1.1\r\n\r\n"),
            ("suffix", "CONNECT x.api.example.com:443 HTTP/1.1\r\n\r\n"),
            ("literal", "CONNECT 1.1.1.1:443 HTTP/1.1\r\n\r\n"),
            ("literal6", "CONNECT [2606:4700::1111]:443 HTTP/1.1\r\n\r\n"),
            ("port", "CONNECT api.example.com:80 HTTP/1.1\r\n\r\n"),
            ("method", "GET api.example.com:443 HTTP/1.1\r\n\r\n"),
            ("version", "CONNECT api.example.com:443 HTTP/1.0\r\n\r\n"),
            ("truncated", "CONNECT api.example.com:443 HTTP/1.1\r\n"),
        ] {
            let (mut client, server) = pair(label);
            client
                .outgoing
                .write_all(request.as_bytes(), LONG)
                .expect("request");
            drop(client.outgoing);
            let _refused = handle(server, &proxy(0));
            assert_eq!(
                read_all(&mut client.incoming),
                "HTTP/1.1 403 Forbidden\r\n\r\n",
                "{label}"
            );
        }
        let (mut client, mut server) = pair("listed");
        client
            .outgoing
            .write_all(b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\ntunnel", LONG)
            .expect("request");
        let host = request_host(&mut server.incoming).expect("listed host");
        assert_eq!(host, "api.example.com");
        drop(client.outgoing);
        assert_eq!(read_all(&mut server.incoming), "tunnel");
    }

    /// ´test:unit:windows-proxy-bounds-the-request-header´
    #[test]
    fn windows_proxy_bounds_the_request_header() {
        let line = "CONNECT api.example.com:443 HTTP/1.1\r\nx: ";
        for (length, accepted) in [(8192, true), (8193, false)] {
            let (mut client, mut server) = pair(&format!("header-{length}"));
            let padding = "a".repeat(length - line.len() - 4);
            client
                .outgoing
                .write_all(format!("{line}{padding}\r\n\r\n").as_bytes(), LONG)
                .expect("header");
            assert_eq!(
                request_host(&mut server.incoming).is_ok(),
                accepted,
                "{length}"
            );
        }
    }

    /// ´test:unit:windows-proxy-refuses-the-sixty-fifth-connection´
    #[test]
    fn windows_proxy_refuses_the_sixty_fifth_connection() {
        for (active, answer) in [
            (MAX_CONNECTIONS, "HTTP/1.1 503 Service Unavailable\r\n\r\n"),
            (MAX_CONNECTIONS - 1, "HTTP/1.1 403 Forbidden\r\n\r\n"),
        ] {
            let (mut client, server) = pair(&format!("limit-{active}"));
            let proxy = proxy(active);
            client
                .outgoing
                .write_all(b"CONNECT other.example.com:443 HTTP/1.1\r\n\r\n", LONG)
                .expect("request");
            dispatch(server, &proxy);
            assert_eq!(read_all(&mut client.incoming), answer, "{active}");
            // The place is free again once the handler has ended.
            let started = Instant::now();
            while proxy.active.load(Ordering::Acquire) != active {
                assert!(started.elapsed() < LONG, "{active} keeps its place");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// ´test:unit:windows-proxy-admits-only-the-container-of-its-run´
    #[test]
    fn windows_proxy_admits_only_the_container_of_its_run() {
        let client = |user: Principal, container| TokenIdentity {
            user,
            container,
            groups: Vec::new(),
        };
        let run = worker("one");
        let other_account = Principal::system().expect("other account");
        for (client, expected) in [
            (client(owner(), Some(run.clone())), true),
            (client(owner(), None), false),
            (client(owner(), Some(worker("two"))), false),
            (client(other_account, Some(run.clone())), false),
        ] {
            assert_eq!(admitted(&client, &owner(), &run), expected, "{client:?}");
        }
    }

    /// The test process holds the owner's token without a container. The access rule
    /// lets it connect, and its valid request is refused all the same.
    ///
    /// ´test:unit:windows-proxy-refuses-an-attested-stranger-and-stops-on-request´
    #[test]
    fn windows_proxy_refuses_an_attested_stranger_and_stops_on_request() {
        let name = unique("stranger");
        let run = worker("one");
        let listener = listen(&name, std::slice::from_ref(&run)).expect("server");
        let proxy = proxy(0);
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        std::thread::scope(|scope| {
            // The listener moves: one thread accepts.
            let server = scope.spawn(|| {
                let listener = listener;
                accept_clients(&listener, &owner(), &run, &proxy, || {
                    // The limit ends the server also when the client's side fails.
                    Ok(stop.load(Ordering::Acquire) || started.elapsed() > LONG)
                })
            });
            let mut client = connect(&name, LONG).expect("client");
            // The refusal can close the channel before the request is written.
            let _sent = client
                .outgoing
                .write_all(b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\n", LONG);
            let answer = read_all(&mut client.incoming);
            stop.store(true, Ordering::Release);
            assert_eq!(answer, "HTTP/1.1 403 Forbidden\r\n\r\n");
            server.join().expect("server thread").expect("stopped");
        });
        assert_eq!(proxy.active.load(Ordering::Acquire), 0);
    }

    /// A private runs root below the test's folder.
    fn runs_root(root: &Path) -> Dir {
        let parent = Dir::open_root(root).expect("held folder");
        create_dir_with(&parent, "runs".as_ref(), &AccessPolicy::owner_only(owner()))
            .expect("runs root")
    }

    /// ´test:unit:windows-second-proxy-of-a-run-fails-and-keeps-the-evidence´
    #[test]
    fn windows_second_proxy_of_a_run_fails_and_keeps_the_evidence() {
        let fixture = tempfile::tempdir().expect("fixture");
        drop(runs_root(fixture.path()));
        let run = format!("second-{}", std::process::id());
        let evidence = fixture
            .path()
            .join("runs")
            .join(format!(".observed-{run}.txt"));
        fs::write(&evidence, "first").expect("evidence of the first proxy");
        let channel = channel_name("fixture", &run).expect("channel");
        let first = listen(&channel, &[]).expect("first proxy");
        let error = serve(&Invocation {
            loop_name: "fixture".to_owned(),
            run,
            hosts: Vec::new(),
            observed_file: Some(evidence.clone()),
        })
        .expect_err("second proxy");
        assert_eq!(
            error.to_string(),
            "proxy-fail: the channel name is already served"
        );
        assert_eq!(error.status, 1);
        assert_eq!(fs::read_to_string(&evidence).expect("evidence"), "first");
        drop(first);
    }

    /// ´test:unit:windows-proxy-observation-is-private-bounded-and-marks-connections´
    #[test]
    fn windows_proxy_observation_is_private_bounded_and_marks_connections() {
        let fixture = tempfile::tempdir().expect("fixture");
        let runs = runs_root(fixture.path());
        let path = fixture.path().join("runs").join(".observed-one.txt");
        let mut state = Observation {
            path: path.clone(),
            runs,
            run: "one".to_owned(),
            hosts: BTreeMap::new(),
        };
        state.publish().expect("marker");
        assert_eq!(
            fs::read_to_string(&path).expect("marker"),
            "mode=observing run=one enforcing=false\n"
        );
        state.note("api.example.com", false).expect("attempt");
        state.note("api.example.com", true).expect("connected");
        state.note("api.example.com", false).expect("same host");
        assert_eq!(
            fs::read_to_string(&path).expect("record"),
            "mode=observing run=one enforcing=false\napi.example.com:443 connected=1\n"
        );
        for number in 0..127 {
            state
                .note(&format!("host{number}.example.com"), false)
                .expect("within the bound");
        }
        assert!(state.note("overflow.example.com", false).is_err());
        assert!(!state.hosts.contains_key("overflow.example.com"));
        let text = fs::read_to_string(&path).expect("record");
        assert_eq!(text.lines().count(), 129);

        let record = state
            .runs
            .open_file(Path::new(".observed-one.txt"), Access::Read)
            .expect("record file");
        verify_exact(record.as_handle(), &AccessPolicy::owner_only(owner())).expect("private");
        assert_eq!(state.runs.read_dir().expect("listing").len(), 1);
    }

    /// ´test:unit:windows-proxy-failed-observation-is-withdrawn´
    #[test]
    fn windows_proxy_failed_observation_is_withdrawn() {
        const FILE_SHARE_READ: u32 = 1;

        let fixture = tempfile::tempdir().expect("fixture");
        let runs = runs_root(fixture.path());
        let path = fixture.path().join("runs").join(".observed-one.txt");
        let mut state = Observation {
            path: path.clone(),
            runs,
            run: "one".to_owned(),
            hosts: BTreeMap::new(),
        };
        state.publish().expect("marker");
        let holder = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .expect("holder that excludes replacing");
        assert!(state.note("api.example.com", false).is_err());
        assert!(state.hosts.is_empty());
        assert_eq!(state.runs.read_dir().expect("listing").len(), 1);
        drop(holder);
        state.note("api.example.com", false).expect("free again");
        assert_eq!(state.runs.read_dir().expect("listing").len(), 1);
        assert!(
            fs::read_to_string(&path)
                .expect("record")
                .contains("api.example.com:443 connected=0")
        );
    }

    /// The hold outlasts one attempt, whose own pauses end after about half a second.
    ///
    /// ´test:unit:windows-proxy-observation-waits-for-the-end-of-a-hold´
    #[test]
    fn windows_proxy_observation_waits_for_the_end_of_a_hold() {
        const FILE_SHARE_READ: u32 = 1;

        let fixture = tempfile::tempdir().expect("fixture");
        let runs = runs_root(fixture.path());
        let path = fixture.path().join("runs").join(".observed-one.txt");
        let mut state = Observation {
            path: path.clone(),
            runs,
            run: "one".to_owned(),
            hosts: BTreeMap::new(),
        };
        state.publish().expect("marker");
        let holder = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .expect("holder that excludes replacing");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            drop(holder);
        });
        state
            .note("api.example.com", false)
            .expect("after the hold");
        release.join().expect("holder");
        assert!(
            fs::read_to_string(&path)
                .expect("record")
                .contains("api.example.com:443 connected=0")
        );
    }

    /// A folder in which the worker may create files is refused; one that it may only
    /// read is held. The same holds for a private runs root two levels below such a
    /// folder, because its place can be taken from above.
    ///
    /// ´test:unit:windows-proxy-refuses-a-runs-root-open-to-the-worker´
    #[test]
    fn windows_proxy_refuses_a_runs_root_open_to_the_worker() {
        let fixture = tempfile::tempdir().expect("fixture");
        let parent = Dir::open_root(fixture.path()).expect("held folder");
        for (name, policy, held) in [
            (
                "open",
                AccessPolicy::drop_box(owner(), worker("one")),
                false,
            ),
            (
                "readable",
                AccessPolicy::owner_and_readers(owner(), worker("one")),
                true,
            ),
        ] {
            let folder = create_dir_with(&parent, name.as_ref(), &policy).expect("folder");
            let private = AccessPolicy::owner_only(owner());
            let middle = create_dir_with(&folder, "middle".as_ref(), &private).expect("middle");
            drop(create_dir_with(&middle, "runs".as_ref(), &private).expect("runs root"));
            drop((middle, folder));
            for below in ["", r"middle\runs"] {
                let runs = fixture.path().join(name).join(below);
                let result = hold_runs(&runs.join(".observed-one.txt"));
                assert_eq!(result.is_ok(), held, "{name} {below}");
                if let Err(error) = result {
                    assert_eq!((error.status, error.kind), (2, "host-unsupported"));
                }
            }
        }
        for path in [
            r"runs\.observed-one.txt",
            r"\\host\share\runs\.observed-one.txt",
        ] {
            let error = hold_runs(Path::new(path)).expect_err(path);
            assert_eq!((error.status, error.kind), (2, "host-unsupported"));
        }
        let absent = fixture.path().join("absent").join(".observed-one.txt");
        assert_eq!(hold_runs(&absent).expect_err("absent root").status, 1);
    }

    /// The upstream answers only after the end of the request, so the reply shows that
    /// one direction ended while the other stayed open.
    ///
    /// ´test:unit:windows-proxy-tunnel-passes-on-the-end-of-one-direction´
    #[test]
    fn windows_proxy_tunnel_passes_on_the_end_of_one_direction() {
        let upstream = TcpListener::bind("127.0.0.1:0").expect("upstream");
        let address = upstream.local_addr().expect("address");
        let vendor = std::thread::spawn(move || {
            let (mut stream, _) = upstream.accept().expect("tunnel");
            stream.set_read_timeout(Some(LONG)).expect("limit");
            let mut request = String::new();
            stream.read_to_string(&mut request).expect("request end");
            stream.write_all(b"reply").expect("reply");
            request
        });
        let (mut client, server) = pair("tunnel");
        client
            .outgoing
            .write_all(b"request", LONG)
            .expect("request");
        drop(client.outgoing);
        let counts = relay(server, TcpStream::connect(address).expect("connected"));
        assert_eq!(counts.expect("relayed"), (7, 5));
        assert_eq!(read_all(&mut client.incoming), "reply");
        assert_eq!(vendor.join().expect("vendor"), "request");
    }
}
