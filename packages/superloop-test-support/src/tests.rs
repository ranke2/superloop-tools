use super::*;
#[cfg(windows)]
use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(windows)]
use std::process::Command;
use std::process::{Child, Stdio};

struct Holder(Option<Child>);

impl Holder {
    fn release(&mut self) {
        if let Some(mut child) = self.0.take() {
            drop(child.kill());
            child.wait().expect("reap holder");
        }
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(unix)]
fn hold_writer(path: &Path) -> Holder {
    let writer = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open writer");
    let metadata = writer.metadata().expect("writer identity");
    let child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::from(writer))
        .spawn()
        .expect("start holder");
    let inherited = fs::metadata(format!("/proc/{}/fd/0", child.id())).expect("held descriptor");
    assert_eq!(identity(&metadata), identity(&inherited));
    Holder(Some(child))
}

/// ´test:unit:staged-writer-does-not-block-published-executable´
#[cfg(unix)]
#[test]
fn staged_writer_does_not_block_published_executable() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let published = directory.path().join("published");
    let mut holder = None;
    publish(&published, b"#!/bin/sh\nexit 0\n", 0o700, None, |stage| {
        holder = Some(hold_writer(stage));
        Ok(())
    })
    .expect("publish while staging writer is held");
    assert!(
        Command::new(&published)
            .status()
            .expect("start published fixture")
            .success()
    );
    holder.as_mut().expect("stage holder").release();

    // This control intentionally holds a published inode open for writing.
    let control = directory.path().join("writable-control");
    publish_new(&control, b"#!/bin/sh\nexit 0\n", 0o700).expect("control fixture");
    let mut control_holder = hold_writer(&control);
    assert_eq!(
        Command::new(&control)
            .status()
            .expect_err("writable image must refuse execution")
            .raw_os_error(),
        Some(26)
    );
    control_holder.release();
    assert!(
        Command::new(&control)
            .status()
            .expect("start released control")
            .success()
    );
}

/// ´test:unit:publication-checks-bytes-mode-and-rewrite-identity´
#[cfg(unix)]
#[test]
fn publication_checks_bytes_mode_and_rewrite_identity() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let destination = directory.path().join("fixture");
    publish_new(&destination, b"first", 0o700).expect("fresh publication");
    assert_eq!(fs::read(&destination).expect("fresh bytes"), b"first");
    assert_eq!(
        regular_metadata(&destination)
            .expect("fresh metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        publish_new(&destination, b"second", 0o700)
            .expect_err("existing fixture")
            .kind(),
        io::ErrorKind::AlreadyExists
    );

    let held = File::open(&destination).expect("hold existing inode");
    let before = identity(&held.metadata().expect("original identity"));
    modify_existing(&destination, b"different bytes", 0o500).expect("in-place modification");
    assert_eq!(identity(&held.metadata().expect("held identity")), before);
    assert_eq!(
        identity(&regular_metadata(&destination).expect("new metadata")),
        before
    );
    assert_eq!(
        fs::read(&destination).expect("new bytes"),
        b"different bytes"
    );
    assert_eq!(
        regular_metadata(&destination)
            .expect("new mode")
            .permissions()
            .mode()
            & 0o777,
        0o500
    );

    let invalid = directory.path().join("invalid");
    fs::create_dir(&invalid).expect("directory fixture");
    assert!(modify_existing(&invalid, b"bad", 0o700).is_err());
    let linked = directory.path().join("linked");
    std::os::unix::fs::symlink(&destination, &linked).expect("symlink fixture");
    assert!(modify_existing(&linked, b"bad", 0o700).is_err());
    assert!(modify_existing(&directory.path().join("absent"), b"bad", 0o700).is_err());

    let failed = directory.path().join("copy-failure");
    let error = publish(&failed, b"bytes", 0o700, None, |stage| {
        fs::remove_file(stage)
    })
    .expect_err("missing staging source must fail");
    assert!(error.to_string().contains("fixture copy failed"));
    assert!(!failed.exists());
}

/// `ERROR_SHARING_VIOLATION`.
#[cfg(windows)]
const SHARING_VIOLATION: Option<i32> = Some(32);

/// Start a child that inherits every inheritable handle and waits for end of input.
#[cfg(windows)]
fn waiting_child() -> Holder {
    let system = std::env::var_os("SystemRoot").expect("Windows directory");
    let child = Command::new(Path::new(&system).join("System32").join("sort.exe"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("start waiting child");
    Holder(Some(child))
}

/// Start a copy of this test program that only lists its tests.
#[cfg(windows)]
fn start(image: &Path) -> io::Result<std::process::ExitStatus> {
    Command::new(image)
        .arg("--list")
        .stdout(Stdio::null())
        .status()
}

/// ´test:unit:child-started-while-writing-does-not-block-published-image´
#[cfg(windows)]
#[test]
fn child_started_while_writing_does_not_block_published_image() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let image = fs::read(std::env::current_exe().expect("test program")).expect("image bytes");
    let published = directory.path().join("published.exe");
    let mut holder = None;
    publish(&published, &image, true, || {
        holder = Some(waiting_child());
        Ok(())
    })
    .expect("publish while a child starts");
    let child = holder
        .as_mut()
        .and_then(|holder| holder.0.as_mut())
        .expect("waiting child");
    assert!(child.try_wait().expect("child state").is_none());
    assert!(start(&published).expect("start published image").success());

    // This control intentionally holds a published image open for writing.
    let writer = fs::OpenOptions::new()
        .write(true)
        .open(&published)
        .expect("open writer");
    assert_eq!(
        start(&published)
            .expect_err("writable image must refuse execution")
            .raw_os_error(),
        SHARING_VIOLATION
    );
    assert_eq!(
        open_as_loader(&published)
            .expect_err("the check must see the writer")
            .raw_os_error(),
        SHARING_VIOLATION
    );
    drop(writer);
    assert!(start(&published).expect("start released image").success());
}

/// ´test:unit:windows-publication-checks-bytes-and-rewrites-in-place´
#[cfg(windows)]
#[test]
fn windows_publication_checks_bytes_and_rewrites_in_place() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let destination = directory.path().join("fixture.exe");
    publish_new(&destination, b"first, longer bytes", 0o700).expect("fresh publication");
    assert_eq!(
        fs::read(&destination).expect("fresh bytes"),
        b"first, longer bytes"
    );
    assert_eq!(
        publish_new(&destination, b"second", 0o700)
            .expect_err("existing fixture")
            .kind(),
        io::ErrorKind::AlreadyExists
    );

    let mut held = File::open(&destination).expect("hold existing file");
    modify_existing(&destination, b"different", 0o500).expect("in-place modification");
    let mut seen = Vec::new();
    held.read_to_end(&mut seen).expect("held bytes");
    assert_eq!(
        seen, b"different",
        "the held file must be the rewritten one"
    );

    let writer = fs::OpenOptions::new()
        .write(true)
        .open(&destination)
        .expect("open writer");
    assert_eq!(
        modify_existing(&destination, b"bad", 0o700)
            .expect_err("another writer must refuse modification")
            .raw_os_error(),
        SHARING_VIOLATION
    );
    drop(writer);
    assert_eq!(fs::read(&destination).expect("kept bytes"), b"different");

    let invalid = directory.path().join("invalid");
    fs::create_dir(&invalid).expect("directory fixture");
    assert!(modify_existing(&invalid, b"bad", 0o700).is_err());
    assert!(modify_existing(&directory.path().join("absent"), b"bad", 0o700).is_err());
}

/// ´test:unit:windows-publication-refuses-links-by-attribute´
#[cfg(windows)]
#[test]
fn windows_publication_refuses_links_by_attribute() {
    let archive = 0x20;
    assert!(require_regular(archive).is_ok());
    assert!(require_regular(archive | ATTRIBUTE_REPARSE_POINT).is_err());
    assert!(require_regular(ATTRIBUTE_DIRECTORY).is_err());
}

/// ´test:unit:windows-publication-leaves-a-link-target-alone´
#[cfg(windows)]
#[test]
#[ignore = "creating a symbolic link requires developer mode or the matching privilege"]
fn windows_publication_leaves_a_link_target_alone() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let destination = directory.path().join("fixture.exe");
    publish_new(&destination, b"target", 0o700).expect("link target");
    let linked = directory.path().join("linked.exe");
    std::os::windows::fs::symlink_file(&destination, &linked).expect("symlink fixture");
    assert!(modify_existing(&linked, b"bad", 0o700).is_err());
    assert_eq!(fs::read(&destination).expect("target bytes"), b"target");
}
