//! Windows refusals of the worker launcher, before any effect.
#![cfg(windows)]

use std::process::Command;

/// Run `worker-run` in an empty profile and return its two streams once the refusal is checked.
fn refused(label: &str, status: i32, arguments: &[&str]) -> (String, String) {
    let profile =
        std::env::temp_dir().join(format!("worker-run-refusal-{label}-{}", std::process::id()));
    std::fs::create_dir(&profile).expect("empty profile");
    let output = Command::new(env!("CARGO_BIN_EXE_worker-run"))
        .args(arguments)
        .current_dir(&profile)
        .env("HOME", &profile)
        .env("USERPROFILE", &profile)
        .env("TEMP", &profile)
        .env("TMP", &profile)
        .env("ENTER_LOOP_REGISTRY", profile.join("registry.toml"))
        .env_remove("RUN_WORKER_ENTRY_BIN")
        .env_remove("RUN_WORKER_GIT_BIN")
        .output()
        .expect("worker-run");
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    assert_eq!(
        std::fs::read_dir(&profile).expect("listing").count(),
        0,
        "{arguments:?}"
    );
    std::fs::remove_dir(profile).expect("cleanup");
    (
        String::from_utf8(output.stdout).expect("UTF-8 report"),
        String::from_utf8(output.stderr).expect("UTF-8 refusal"),
    )
}

fn assert_report(report: &str) {
    assert!(report.starts_with("RUN-REPORT exit=2 wall="), "{report}");
    assert!(report.ends_with("s verdict=usage\n"), "{report}");
    assert_eq!(report.lines().count(), 1, "{report}");
}

/// Without a registry no public command, neither outside nor inside a loop, has an effect.
/// Only the outer one writes a run report.
///
/// ´claim:runworker:a-windows-worker-command-without-a-registry-refuses-and-creates-nothing´
/// ´test:integration:windows-worker-commands-refuse-an-absent-registry-and-create-nothing´
#[test]
fn windows_worker_commands_refuse_an_absent_registry_and_create_nothing() {
    for arguments in [
        &[
            "_entered", "prepare", "alpha", "rw1", "c0ffee", "--hub", "hub.git", "--brief",
            "brief.md",
        ][..],
        &[
            "_entered", "launch", "alpha", "rw1", "--driver", "claude", "--estate", "estate",
        ],
        &["_entered", "watch", "alpha", "rw1"],
        &["_entered", "close", "alpha", "rw1"],
    ] {
        let (inner, refusal) = refused("public", 4, arguments);
        assert!(
            refusal.starts_with("REFUSED could not read loop registry: "),
            "{refusal}"
        );
        assert_eq!(inner, "");
        let (report, outer) = refused("public", 4, &arguments[1..]);
        assert_eq!(outer, refusal);
        assert!(report.starts_with("RUN-REPORT exit=4 wall="), "{report}");
        assert!(report.ends_with("s verdict=refused\n"), "{report}");
    }
}

/// The private mail entries refuse with and without operands and write no run report.
///
/// ´claim:runworker:a-private-windows-mail-entry-refuses-by-name-without-a-run-report´
/// ´test:integration:windows-private-mail-entries-refuse-by-name´
#[test]
fn windows_private_mail_entries_refuse_by_name() {
    for entry in [
        "_mail-worker-birth",
        "_mail-worker-home",
        "_mail-worker-state",
        "_mail-worker-pins",
    ] {
        for arguments in [&[entry][..], &[entry, "home", "alpha"]] {
            assert_eq!(
                refused("private", 2, arguments),
                (
                    String::new(),
                    format!("REFUSED host-unsupported: worker-run {entry} requires mail-store\n")
                )
            );
        }
    }
}

/// Usage refusals keep their text on Windows, with control characters escaped.
///
/// ´claim:runworker:a-malformed-windows-worker-command-refuses-on-one-escaped-line´
/// ´test:integration:windows-malformed-worker-commands-keep-their-usage-refusal´
#[test]
fn windows_malformed_worker_commands_keep_their_usage_refusal() {
    for (arguments, expected) in [
        (&[][..], "REFUSED usage: worker-run "),
        (
            &["fetch", "alpha", "rw1"],
            "REFUSED fetch: fetch arrives with the loop-side export path it depends on\n",
        ),
        (
            &["watch", "alpha", "../rw1"],
            "REFUSED bad lane name: \"../rw1\"\n",
        ),
        (
            &["watch", "alpha", "rw1", "--a\nb=1"],
            "REFUSED unknown option --a\\nb: usage: worker-run ",
        ),
    ] {
        let (report, refusal) = refused("usage", 2, arguments);
        assert!(refusal.starts_with(expected), "{refusal}");
        assert_eq!(refusal.lines().count(), 1, "{refusal}");
        assert_report(&report);
    }
}
