use std::path::{Path, PathBuf};

use loop_home::registry::Boundary;
use serde_json::{Value, json};
use superloop_cli_common::platform::access::AccessPolicy;

use super::{
    CODEX, MANIFEST, PROGRAMS, RECORD_FILE, TEMPLATES, Template, previous_template,
    publish_generation, read_generation, require_open_area,
};
use crate::held::holds;
use crate::pinned::fixtures::{file, folder, private, shared};

fn record() -> Value {
    json!({
        "schema": 2, "platform": "windows", "loop": "alpha", "phase": "complete",
        "image_digest": "sha256:0", "tools_commit": "0", "source_fingerprint": "0",
        "template_dir": r"C:\fixture\new", "proxy_bin": r"C:\proxy.exe", "proxy_sha256": "0",
    })
}

/// ´test:unit:windows-install-generation-refuses-another-form-and-rule´
#[test]
fn windows_install_generation_refuses_another_form_and_rule() {
    let home = tempfile::tempdir().expect("home");
    let loops = home.path().join(r".config\loops");
    std::fs::create_dir_all(&loops).expect("configuration");
    let configuration = folder(&loops, "alpha", &private());
    assert_eq!(read_generation(home.path(), "alpha").expect("absent"), None);
    let read = |record: &Value, policy: &AccessPolicy| {
        let path = file(
            &configuration,
            RECORD_FILE,
            policy,
            record.to_string().as_bytes(),
        );
        let result = read_generation(home.path(), "alpha").map_err(|error| error.kind);
        std::fs::remove_file(path).expect("removed record");
        result
    };
    assert!(read(&record(), &private()).expect("record").is_some());
    assert_eq!(read(&record(), &shared()), Err("protected-file"));
    for (key, value) in [
        ("schema", json!(1)),
        ("platform", json!("linux")),
        ("loop", json!("beta")),
        ("phase", json!("other")),
        ("unit_dir", json!("/units")),
        ("proxy_bin", Value::Null),
    ] {
        let mut other = record();
        other[key] = value;
        assert_eq!(read(&other, &private()), Err("install-generation"), "{key}");
    }
}

/// ´test:unit:windows-install-replaces-only-a-recorded-pointer´
#[test]
fn windows_install_replaces_only_a_recorded_pointer() {
    let home = tempfile::tempdir().expect("home");
    let loops = home.path().join(r".config\loops");
    std::fs::create_dir_all(&loops).expect("configuration");
    let configuration = folder(&loops, "alpha", &private());
    let read = |record: &Value| {
        let path = file(
            &configuration,
            RECORD_FILE,
            &private(),
            record.to_string().as_bytes(),
        );
        let prior = read_generation(home.path(), "alpha").expect("record");
        std::fs::remove_file(path).expect("removed record");
        prior
    };
    let complete = read(&record());
    let mut unfinished = record();
    unfinished["phase"] = json!("preparing");
    unfinished["previous_template_dir"] = json!(r"C:\fixture\old");
    let unfinished = read(&unfinished);
    let (old, new, next) = (
        Path::new(r"C:\fixture\old"),
        Path::new(r"C:\fixture\new"),
        Path::new(r"C:\fixture\next"),
    );
    for (current, target, prior, expected) in [
        (None, new, &None, Ok(None)),
        (Some(new), new, &complete, Ok(None)),
        (Some(new), next, &complete, Ok(Some(new))),
        // An interrupted installation left the earlier pointer.
        (Some(old), new, &unfinished, Ok(Some(old))),
        (Some(new), new, &unfinished, Ok(None)),
        (Some(old), new, &None, Err("install-conflict")),
        (Some(old), new, &complete, Err("install-conflict")),
        (Some(next), new, &unfinished, Err("install-conflict")),
    ] {
        assert_eq!(
            previous_template(current, target, prior.as_ref()).map_err(|error| error.kind),
            expected.map(|path| path.map(Path::to_owned)) as Result<Option<PathBuf>, _>,
            "{current:?} {target:?}"
        );
    }
}

/// One refusal is what a single attempt meets, so the second shows the wait.
///
/// ´test:unit:windows-install-waits-for-its-held-record´
#[test]
fn windows_install_waits_for_its_held_record() {
    let home = tempfile::tempdir().expect("home");
    let loops = home.path().join(r".config\loops");
    std::fs::create_dir_all(&loops).expect("configuration");
    let configuration = folder(&loops, "alpha", &private());
    let mut unfinished = record();
    unfinished["phase"] = json!("preparing");
    let path = file(
        &configuration,
        RECORD_FILE,
        &private(),
        unfinished.to_string().as_bytes(),
    );
    let read = || read_generation(home.path(), "alpha").expect("record");
    let completed = read().expect("present record").completed();
    holds::hold(&path, holds::Until::Refused(2));
    publish_generation(home.path(), &completed).expect("record after the hold");
    assert!(!holds::holding());
    assert_eq!(read(), Some(completed));
}

/// The manifest waits past a second refusal. The charter gives up at the first one, and the
/// manifest, which comes after it, then keeps vouching for the earlier texts.
///
/// ´test:unit:windows-install-waits-for-a-held-manifest-only´
#[test]
fn windows_install_waits_for_a_held_manifest_only() {
    let home = tempfile::tempdir().expect("home");
    let area = folder(home.path(), "area", &private());
    let place = [TEMPLATES, CODEX.name, "digest"]
        .iter()
        .fold(area.clone(), |parent, name| {
            folder(&parent, name, &private())
        });
    folder(&place, PROGRAMS, &private());
    let names = [CODEX.config, CODEX.charter, MANIFEST];
    for name in names {
        file(&place, name, &private(), b"earlier");
    }
    let mut template = Template {
        vendor: CODEX,
        folder: place.clone(),
        programs: Vec::new(),
        programs_present: true,
        texts: names.map(|name| (name, b"new".to_vec())).into(),
        stale: vec![0, 1, 2],
    };
    let read = |name| std::fs::read(place.join(name)).expect("text");

    holds::hold(&place.join(CODEX.charter), holds::Until::Refused(1));
    let error = template
        .write(&area, "digest", "1")
        .expect_err("held charter");
    assert_eq!((error.status, error.kind), (1, "build-publish"));
    assert!(!holds::holding());
    assert_eq!(names.map(read), [&b"new"[..], b"earlier", b"earlier"]);

    template.stale = vec![1, 2];
    holds::hold(&place.join(MANIFEST), holds::Until::Refused(2));
    template
        .write(&area, "digest", "2")
        .expect("manifest after the hold");
    assert!(!holds::holding());
    assert_eq!(names.map(read), [b"new"; 3]);
}

/// ´test:unit:windows-install-names-the-loop-areas-that-it-refuses´
#[test]
fn windows_install_names_the_loop_areas_that_it_refuses() {
    assert!(require_open_area("install", Boundary::Owner).is_ok());
    for (command, boundary, line) in [
        (
            "install",
            Boundary::Lock,
            "host-unsupported: install requires a loop area that is open while nobody has entered it",
        ),
        (
            "repair",
            Boundary::EntryService,
            "identity-strength-insufficient: repair accepts a loop with the boundary owner, found entry-service",
        ),
    ] {
        let error = require_open_area(command, boundary).expect_err("refused area");
        assert_eq!((error.status, error.line().as_str()), (2, line));
    }
}
