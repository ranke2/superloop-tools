//! Shell operands keep their POSIX meaning on every host.

mod support;

use execute_command::checks;
use execute_command::posix::{Component, basename, components, depth, is_absolute, join};
use execute_command::request::HygieneObservation;
use serde_json::json;

/// ´test:integration:posix-components-have-one-meaning-on-every-host´
#[test]
fn posix_components_have_one_meaning_on_every_host() {
    use Component::{Current, Normal, Parent, Root};
    for (path, absolute, named, expected) in [
        ("", false, 0, vec![]),
        ("/", true, 0, vec![Root]),
        ("//", true, 0, vec![Root]),
        ("/etc", true, 1, vec![Root, Normal("etc")]),
        (
            "//usr//lib/",
            true,
            2,
            vec![Root, Normal("usr"), Normal("lib")],
        ),
        ("/./etc/.", true, 1, vec![Root, Normal("etc")]),
        (".", false, 0, vec![Current]),
        ("./a/./b", false, 2, vec![Current, Normal("a"), Normal("b")]),
        ("a/../b", false, 2, vec![Normal("a"), Parent, Normal("b")]),
        (".a/..b", false, 2, vec![Normal(".a"), Normal("..b")]),
        (r"a\..\b", false, 1, vec![Normal(r"a\..\b")]),
        ("C:/data", false, 2, vec![Normal("C:"), Normal("data")]),
    ] {
        assert_eq!(is_absolute(path), absolute, "{path}");
        assert_eq!(depth(path), named, "{path}");
        assert_eq!(components(path).collect::<Vec<_>>(), expected, "{path}");
    }
}

/// ´test:integration:posix-join-and-basename-use-only-the-slash´
#[test]
fn posix_join_and_basename_use_only_the_slash() {
    for (base, rest, expected) in [
        ("/srv/checkout", "target", "/srv/checkout/target"),
        ("/srv/checkout/", "target", "/srv/checkout/target"),
        ("/", "etc", "/etc"),
        ("", "target", "target"),
        ("/srv", "", "/srv/"),
        ("/srv", "/etc", "/etc"),
        ("/srv", r"C:\data", r"/srv/C:\data"),
    ] {
        assert_eq!(join(base, rest), expected, "{base} and {rest}");
    }
    for (path, expected) in [
        ("rm", "rm"),
        ("/usr/bin/rm", "rm"),
        ("./rm", "rm"),
        ("bin/", ""),
        ("", ""),
        (r"bin\rm", r"bin\rm"),
    ] {
        assert_eq!(basename(path), expected, "{path}");
    }
}

/// Exhaust short spellings against the native path type of a POSIX host.
/// ´test:integration:posix-paths-agree-with-the-native-type-on-unix´
#[cfg(unix)]
#[test]
fn posix_paths_agree_with_the_native_type_on_unix() {
    use std::path::{Component as Native, Path};

    let mut spellings = vec![String::new()];
    let mut start = 0;
    for _ in 0..6 {
        let end = spellings.len();
        for index in start..end {
            for piece in ["/", ".", "a", "\\"] {
                spellings.push(format!("{}{piece}", spellings[index]));
            }
        }
        start = end;
    }
    for path in &spellings {
        let native: Vec<_> = Path::new(path)
            .components()
            .map(|component| match component {
                Native::RootDir => Component::Root,
                Native::CurDir => Component::Current,
                Native::ParentDir => Component::Parent,
                Native::Normal(name) => Component::Normal(name.to_str().expect("fixture text")),
                Native::Prefix(_) => panic!("a POSIX path has no prefix: {path}"),
            })
            .collect();
        assert_eq!(components(path).collect::<Vec<_>>(), native, "{path}");
        assert_eq!(is_absolute(path), Path::new(path).is_absolute(), "{path}");
    }
    let short: Vec<_> = spellings.iter().filter(|path| path.len() <= 3).collect();
    for base in &short {
        for rest in &short {
            assert_eq!(
                Path::new(base).join(rest).to_str(),
                Some(join(base, rest).as_str()),
                "{base} and {rest}"
            );
        }
    }
}

/// ´test:integration:destructive-operands-are-judged-alike-on-every-host´
#[test]
fn destructive_operands_are_judged_alike_on_every_host() {
    let observation = HygieneObservation::Shell {
        timeout_ms: None,
        declared_background: None,
    };
    for (operand, refused) in [
        ("/", true),
        ("/etc", true),
        ("//etc/", true),
        ("/usr/lib", true),
        ("/usr/./lib/", true),
        ("/usr/lib/x/..", true),
        ("~", true),
        ("~/one", true),
        ("$HOME", true),
        ("${HOME}/one", true),
        ("build/../..", true),
        ("/work/area/project", true),
        ("/work/area/project/", true),
        ("/work/area/project/build", false),
        ("/var/log/archive", false),
        ("~/one/two", false),
        ("./build", false),
        ("build/..generated", false),
    ] {
        let request = support::request(&format!("rm -rf {operand}"), "/work/area/project");
        let verdict = checks::hygiene(&request, &observation, "estate").unwrap();
        let rule = verdict.map(|verdict| {
            serde_json::to_value(verdict).unwrap()["correction"]["rule"]
                .as_str()
                .unwrap()
                .to_owned()
        });
        assert_eq!(
            rule.as_deref(),
            refused.then_some("bounded-destructive-operands"),
            "{operand}"
        );
    }
}

/// ´test:integration:project-reads-reject-posix-traversal-on-every-host´
#[test]
fn project_reads_reject_posix_traversal_on_every_host() {
    let request = support::request("native observation", "/project");
    for (path, matches) in [
        ("docs/guide.md", true),
        ("./docs//guide.md", true),
        ("docs/..guide.md", true),
        ("..", false),
        ("docs/../guide.md", false),
        ("docs/..", false),
        ("/etc/hosts", false),
    ] {
        let fields = json!({ "file_path": path });
        let observation = HygieneObservation::Native {
            tool: "Read",
            fields: fields.as_object().unwrap(),
        };
        assert_eq!(
            checks::matching_read_only_entry(&request, &observation).is_some(),
            matches,
            "{path}"
        );
    }
}
