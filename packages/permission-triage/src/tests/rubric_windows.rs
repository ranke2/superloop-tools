//! Windows rubric loader tests. A junction carries every proof that a link is refused.

use std::fs;
use std::path::Path;

use super::{
    MAX_OWNER_RUBRIC_BYTES, RubricError, load_rubrics_from_path,
    load_rubrics_from_test_environment_value, refused_worker_rubric_roots, sha256_digest,
};
use crate::role::{Fixture, junction};

/// ´test:crate:windows-rubric-loads-exact-bytes-or-reports-absence´
#[test]
fn windows_rubric_loads_exact_bytes_or_reports_absence() {
    let fixture = Fixture::new("rubric");
    let path = fixture.path().join("owner.md");
    let load = || load_rubrics_from_test_environment_value(Some(path.clone().into_os_string()));
    assert!(load().expect("absent rubric").owner().is_none());

    fs::write(&path, "deny\r\n").expect("rubric");
    let loaded = load().expect("rubric");
    let owner = loaded.owner().expect("owner rubric");
    assert_eq!(owner.text(), "deny\r\n");
    assert_eq!(owner.digest(), sha256_digest(b"deny\r\n"));

    let limit = usize::try_from(MAX_OWNER_RUBRIC_BYTES).expect("small limit");
    fs::write(&path, vec![b'x'; limit]).expect("rubric");
    load().expect("rubric at the limit");
    fs::write(&path, vec![b'x'; limit + 1]).expect("rubric");
    assert!(matches!(load(), Err(RubricError::OwnerTooLarge(_))));
    fs::write(&path, [0xff]).expect("rubric");
    assert!(matches!(load(), Err(RubricError::OwnerInvalidUtf8)));
}

/// ´test:crate:windows-rubric-refuses-links-and-foreign-objects´
#[test]
fn windows_rubric_refuses_links_and_foreign_objects() {
    let fixture = Fixture::new("rubric-links");
    let directory = fixture.path().join("rubrics");
    fs::create_dir(&directory).expect("directory");
    fs::write(directory.join("owner.md"), "deny").expect("rubric");
    load_rubrics_from_path(Some(&directory.join("owner.md"))).expect("plain path");

    let link = fixture.path().join("link");
    junction(&link, &directory);
    // The rubric is reachable through the link, so only the refusal keeps it out.
    fs::read(link.join("owner.md")).expect("reachable rubric");
    for path in [link.join("owner.md"), link] {
        assert!(
            matches!(
                load_rubrics_from_path(Some(&path)),
                Err(RubricError::OwnerFinalSymlink)
            ),
            "{}",
            path.display()
        );
    }
    assert!(matches!(
        load_rubrics_from_path(Some(&directory)),
        Err(RubricError::OwnerNotRegularFile)
    ));
    assert!(matches!(
        load_rubrics_from_path(Some(Path::new("owner.md"))),
        Err(RubricError::OwnerPathNotAbsolute(_))
    ));
    for path in [
        directory.join("owner.md:stream"),
        directory.join("nul"),
        directory.join("..").join("owner.md"),
        Path::new(r"\\server\share\owner.md").to_path_buf(),
        Path::new(r"C:\owner.md").to_path_buf(),
    ] {
        assert!(
            matches!(
                load_rubrics_from_path(Some(&path)),
                Err(RubricError::OwnerOpen(_))
            ),
            "{}",
            path.display()
        );
    }
}

/// ´test:crate:windows-rubric-roots-with-a-backslash-grant-nothing´
#[test]
fn windows_rubric_roots_with_a_backslash_grant_nothing() {
    assert_eq!(
        refused_worker_rubric_roots("`/domain/`", "`/domain/sub/`"),
        Vec::<String>::new()
    );
    assert_eq!(
        refused_worker_rubric_roots("`/domain/`", r"`/domain/x\..\..\other/`"),
        [r"/domain/x\..\..\other/"]
    );
    assert_eq!(
        refused_worker_rubric_roots(r"`/domain\sub/`", "`/domain/sub/`"),
        ["/domain/sub/"]
    );
}
