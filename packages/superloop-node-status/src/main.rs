#[cfg(unix)]
use std::os::unix::process::ExitStatusExt as _;
mod ssh;
#[cfg(unix)]
mod storage;

/// Storage commands on Windows: the sampler and its archive belong to a Linux
/// node, so both commands refuse by name before touching any path.
#[cfg(windows)]
mod storage {
    use std::io;
    use std::path::Path;

    fn refuse(command: &str, property: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("host-unsupported: {command} requires {property}"),
        )
    }

    pub fn sample(_config: &Path, _state: &Path) -> io::Result<serde_json::Value> {
        Err(refuse(
            "storage sample",
            "Linux mount identity and project attributes",
        ))
    }

    pub fn export_page(_state: &Path, _after: u64, _limit: usize) -> io::Result<Vec<u8>> {
        Err(refuse(
            "storage export",
            "a sample archive kept by the Linux sampler",
        ))
    }
}

use clap::{Parser, Subcommand};
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::{ExitCode, ExitStatus};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    version,
    about = "Compare loads of NODES through the selected loop's SSH aliases"
)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(long)]
    ssh_config: Option<PathBuf>,
    #[arg(long)]
    known_hosts: Option<PathBuf>,
    #[arg(value_name = "LOOP")]
    loop_name: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    Storage {
        #[command(subcommand)]
        command: StorageCommand,
    },
}

#[derive(Subcommand)]
enum StorageCommand {
    Sample {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
    },
    Export {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long, default_value_t = 0)]
        after_sequence: u64,
        #[arg(long, default_value_t = 16)]
        limit: usize,
    },
}

struct Load {
    cores: u32,
    values: [f64; 3],
    ratio: String,
}

fn parse(bytes: &[u8]) -> Option<Load> {
    let text = std::str::from_utf8(bytes).ok()?;
    let fields: Vec<_> = text.split_whitespace().collect();
    let [cores, one, five, fifteen] = fields.as_slice() else {
        return None;
    };
    let cores = cores.parse::<u32>().ok().filter(|count| *count > 0)?;
    let values = [
        one.parse::<f64>().ok()?,
        five.parse::<f64>().ok()?,
        fifteen.parse::<f64>().ok()?,
    ];
    if values.iter().any(|load| !load.is_finite() || *load < 0.0) {
        return None;
    }
    Some(Load {
        cores,
        values,
        ratio: format!("{:.3}", values[0] / f64::from(cores)),
    })
}

fn deadline(limit: Duration) -> String {
    format!("deadline_ms={} expired", limit.as_millis())
}

/// Describe an unsuccessful end: on Unix the status comes from `timeout`, whose
/// own statuses report the deadline and wrapper failures, or from a signal.
#[cfg(unix)]
fn unsuccessful_end(status: ExitStatus, last: &str, limit: Duration) -> String {
    match status.code() {
        Some(124 | 137) => deadline(limit),
        Some(code @ 125..=127) => format!("wrapper_exit={code} stderr_last={last:?}"),
        Some(code) => format!("ssh_exit={code} stderr_last={last:?}"),
        None => format!(
            "ssh_signal={} stderr_last={last:?}",
            status.signal().unwrap_or_default()
        ),
    }
}

/// Describe an unsuccessful end: on Windows no wrapper runs and the client
/// measures the deadline itself, so every status is the one SSH ended with.
/// Every ended process carries a code there.
#[cfg(windows)]
fn unsuccessful_end(status: ExitStatus, last: &str, _limit: Duration) -> String {
    status.code().map_or_else(
        || format!("ssh_status={status} stderr_last={last:?}"),
        |code| format!("ssh_exit={code} stderr_last={last:?}"),
    )
}

/// Status of a failed command: every Unix failure is a runtime failure.
#[cfg(unix)]
const fn failure_status(_error: &io::Error) -> ExitCode {
    ExitCode::FAILURE
}

/// Status of a failed command: a named Windows refusal is status 2, and every
/// other failure is a runtime failure.
#[cfg(windows)]
fn failure_status(error: &io::Error) -> ExitCode {
    if error.kind() == io::ErrorKind::Unsupported {
        ExitCode::from(2)
    } else {
        ExitCode::FAILURE
    }
}

fn run(args: Args, out: &mut impl io::Write) -> io::Result<()> {
    let loop_name = args
        .loop_name
        .ok_or_else(|| io::Error::other("LOOP is required"))?;
    let known_hosts = args
        .known_hosts
        .ok_or_else(|| io::Error::other("--known-hosts is required"))?;
    if !ssh::name(&loop_name) {
        return Err(io::Error::other(format!(
            "configuration invalid loop {loop_name:?}"
        )));
    }
    let raw =
        std::env::var("NODES").map_err(|_| io::Error::other("configuration NODES is required"))?;
    let nodes: Vec<_> = raw.split_whitespace().collect();
    if nodes.is_empty() || nodes.iter().any(|node| !ssh::name(node)) {
        return Err(io::Error::other(format!(
            "configuration invalid NODES {raw:?}"
        )));
    }
    let aliases: Vec<_> = nodes
        .iter()
        .map(|node| format!("{node}-{loop_name}"))
        .collect();
    let transport = ssh::Transport::new(args.ssh_config, &known_hosts, &aliases)?;
    let timeout = ssh::milliseconds("NODE_STATUS_TIMEOUT_MS", 8_000, true)
        .map_err(|error| io::Error::other(format!("configuration {error}")))?;
    compare(&transport, &nodes, &aliases, timeout, out)
}

/// Read every node in turn through its alias and name the lighter one.
fn compare(
    transport: &ssh::Transport,
    nodes: &[&str],
    aliases: &[String],
    timeout: Duration,
    out: &mut impl io::Write,
) -> io::Result<()> {
    let mut best: Option<(&str, f64)> = None;
    let mut failures = Vec::new();
    for (node, alias) in nodes.iter().zip(aliases) {
        let reading = transport
            .read(
                alias,
                "echo \"$(nproc) $(cut -d\" \" -f1-3 /proc/loadavg)\"",
                timeout,
            )
            .map_err(|error| io::Error::other(format!("transport alias={alias} spawn: {error}")))?;
        let result = match reading {
            Ok(result) if result.status.success() => result,
            unsuccessful => {
                let end = unsuccessful.map_or_else(
                    |cause| cause,
                    |result| {
                        let stderr = String::from_utf8_lossy(&result.stderr);
                        let last = stderr.lines().last().unwrap_or("");
                        unsuccessful_end(result.status, last, timeout)
                    },
                );
                let cause = format!("transport alias={alias} {end}");
                writeln!(out, "{node} unreachable {cause}")?;
                failures.push(cause);
                continue;
            }
        };
        let Some(load) = parse(&result.stdout) else {
            let cause = format!(
                "load alias={alias} unparsed={:?}",
                String::from_utf8_lossy(&result.stdout)
            );
            writeln!(out, "{node} invalid-load {cause}")?;
            failures.push(cause);
            continue;
        };
        writeln!(
            out,
            "{node} cores={} load={} {} {} ratio={}",
            load.cores, load.values[0], load.values[1], load.values[2], load.ratio
        )?;
        let ratio = load.ratio.parse::<f64>().map_err(io::Error::other)?;
        if best.is_none_or(|(_, previous)| ratio < previous) {
            best = Some((node, ratio));
        }
    }
    let (node, _) = best.ok_or_else(|| io::Error::other(failures.join("; ")))?;
    writeln!(out, "LIGHTER={node}")
}

fn main() -> ExitCode {
    superloop_machine_output::version_or_exit(
        env!("CARGO_BIN_NAME"),
        env!("CARGO_PKG_VERSION"),
        None,
    );
    let start = Instant::now();
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(error) => {
            let code = error.exit_code();
            let _printed = error.print();
            return ExitCode::from(u8::try_from(code).unwrap_or(2));
        }
    };
    if let Some(Command::Storage { command }) = &args.command {
        let result = match command {
            StorageCommand::Sample { config, state_dir } => storage::sample(config, state_dir)
                .and_then(|row| serde_json::to_vec(&row).map_err(io::Error::other)),
            StorageCommand::Export {
                state_dir,
                after_sequence,
                limit,
            } => storage::export_page(state_dir, *after_sequence, *limit),
        };
        return match result.and_then(|bytes| {
            let mut out = io::stdout().lock();
            out.write_all(&bytes)?;
            out.write_all(b"\n")
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                let _printed = writeln!(io::stderr().lock(), "STORAGE-FAILED {error}");
                failure_status(&error)
            }
        };
    }
    let result = run(args, &mut io::stdout().lock());
    conclude(
        result,
        start.elapsed(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

/// Report the elapsed wall in every case and the cause of a failure, and choose
/// the status of the load comparison.
fn conclude(
    result: io::Result<()>,
    elapsed: Duration,
    out: &mut impl io::Write,
    diagnostics: &mut impl io::Write,
) -> ExitCode {
    let wall = writeln!(out, "NODE-STATUS-DURATION-MS {}", elapsed.as_millis());
    if let Err(error) = result.and(wall) {
        let _printed = writeln!(diagnostics, "NODE-STATUS-FAILED {error}");
        failure_status(&error)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics if a load reading is misread or a malformed one is accepted.
    /// ´test:unit:load-reading-is-parsed-or-rejected´
    #[test]
    fn load_reading_is_parsed_or_rejected() {
        for (reading, cores, one, ratio) in [
            ("8 4 3 2\n", 8, 4.0, "0.500"),
            ("16 2.00 3.50 4.25\r\n", 16, 2.0, "0.125"),
            ("3 1 0 0", 3, 1.0, "0.333"),
        ] {
            let load = parse(reading.as_bytes()).unwrap();
            assert_eq!(load.cores, cores);
            assert!((load.values[0] - one).abs() < f64::EPSILON);
            assert_eq!(load.ratio, ratio);
        }
        for reading in [
            "",
            "8 4 3",
            "8 4 3 2 1",
            "0 1 1 2",
            "8 nan 1 2",
            "8 inf 1 2",
            "8 -1 1 2",
            "-8 1 1 2",
            "8 x 1 2",
        ] {
            assert!(parse(reading.as_bytes()).is_none(), "{reading:?}");
        }
        assert!(parse(b"8 4 3 \xff").is_none());
    }

    /// # Panics
    /// Panics if a status that `timeout` reserves on Unix hides the SSH exit.
    /// ´test:unit:windows-reserved-statuses-stay-ssh-exits´
    #[cfg(windows)]
    #[test]
    fn windows_reserved_statuses_stay_ssh_exits() {
        use std::os::windows::process::ExitStatusExt as _;
        for code in [1, 124, 125, 126, 127, 137, 255] {
            assert_eq!(
                unsuccessful_end(ExitStatus::from_raw(code), "detail", Duration::from_secs(8)),
                format!("ssh_exit={code} stderr_last=\"detail\"")
            );
        }
    }
}
