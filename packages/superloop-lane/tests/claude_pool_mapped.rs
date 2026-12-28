#![cfg(unix)]

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

/// Mapped ownership and restart exercise for the import and reverse routes.
/// # Panics
/// Panics only if the mapped synthetic fixture fails after its namespace probe succeeds.
/// ´claim:superlooplane:claude-pool-mapped-import-and-rollback-restart´
/// ´test:integration:claude-pool-mapped-import-and-rollback-restart´
#[test]
fn claude_pool_mapped_import_and_rollback_restart() {
    let podman = Path::new("/usr/bin/podman");
    if !podman.exists() {
        writeln!(
            std::io::stderr().lock(),
            "SKIP mapped Claude pool: Podman is absent"
        )
        .ok();
        return;
    }
    let probe = Command::new(podman).args(["unshare", "true"]).status();
    if !probe.is_ok_and(|status| status.success()) {
        writeln!(
            std::io::stderr().lock(),
            "SKIP mapped Claude pool: rootless namespace is unavailable"
        )
        .ok();
        return;
    }
    let work = tempfile::tempdir().expect("synthetic mapped work");
    let uid_probe = work.path().join("mapped-uid-probe");
    std::fs::write(&uid_probe, b"synthetic").expect("uid probe");
    let mapping = Command::new(podman)
        .args(["unshare", "chown", "2025:2025"])
        .arg(&uid_probe)
        .status();
    if !mapping.is_ok_and(|status| status.success()) {
        writeln!(
            std::io::stderr().lock(),
            "SKIP mapped Claude pool: uid 2025 is not mapped"
        )
        .ok();
        return;
    }
    let binary = env!("CARGO_BIN_EXE_superloop-lane");
    for script in [
        "claude_pool_import_mapped.sh",
        "claude_pool_rollback_mapped.sh",
    ] {
        let output = Command::new(podman)
            .args(["unshare", "sh"])
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests")
                    .join(script),
            )
            .env("TMPDIR", work.path())
            .env("SUPERLOOP_TEST_BINARY", binary)
            .env("SUPERLOOP_TEST_POOL_UID", "2025")
            .output()
            .expect("mapped fixture started");
        assert!(
            output.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("RUN-REPORT exit=0"));
    }
}
