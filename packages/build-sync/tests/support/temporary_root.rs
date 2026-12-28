use std::path::PathBuf;

/// Unix resolves the explicitly assigned fixture storage before allocating any files.
///
/// # Panics
/// Panics if TMPDIR is unset, inaccessible or resolves under /tmp.
#[cfg(unix)]
pub fn temporary_root() -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("TMPDIR").expect("fixture TMPDIR must be set; /tmp fallback is forbidden"),
    )
    .canonicalize()
    .expect("fixture TMPDIR must resolve to an accessible directory");
    assert!(
        !root.starts_with("/tmp"),
        "fixture TMPDIR must not resolve under /tmp: {}",
        root.display()
    );
    root
}

/// Windows uses the storage Cargo assigns to integration tests inside the build directory, in the
/// drive form that Cargo and Meson report.
///
/// # Panics
/// Panics if Cargo's test storage is inaccessible or has no drive form.
#[cfg(windows)]
pub fn temporary_root() -> PathBuf {
    let root = std::fs::canonicalize(env!("CARGO_TARGET_TMPDIR"))
        .expect("Cargo test storage must resolve to an accessible directory");
    root.to_str()
        .and_then(|text| text.strip_prefix(r"\\?\"))
        .filter(|text| !text.starts_with("UNC"))
        .expect("Cargo test storage must be on a drive")
        .into()
}
