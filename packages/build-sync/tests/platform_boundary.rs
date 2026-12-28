// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Torrust project contributors

//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`the_windows_interface_stays_in_its_two_places`] | platform | Every Rust source and manifest that reaches the Windows system interface belongs to the platform layer or to the entry service, and each of these permitted places reaches it. |
//! | [`invented_violations_are_found_in_a_probe_tree`] | platform | The measurement finds the interface in code, in own foreign bindings, in every kind of dependency table, and behind a renamed dependency or another interface crate even in a permitted manifest; it passes over comments, string literals, build output and the workspace declaration under its own name. |

//! Boundary of the Windows system interface within the repository.
//!
//! The measurement reads names, foreign blocks and the `system` calling convention.
//! It does not expand macros, follow re-exports, or judge external crates that wrap
//! the interface under a name of their own.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

#[path = "support/dependency_tables.rs"]
mod dependency_tables;
#[path = "support/temporary_root.rs"]
mod temporary_root;

/// The dependency that carries the Windows system interface.
const DEPENDENCY: &str = "windows-sys";

/// The name of that dependency in Rust source.
const CRATE: &str = "windows_sys";

/// The places that may reach the interface: the shared platform layer, and the
/// entry service, which makes its own system calls.
const PERMITTED: [&str; 4] = [
    "packages/superloop-cli-common/Cargo.toml",
    "packages/superloop-cli-common/src/platform/",
    "packages/superloop-entry/Cargo.toml",
    "packages/superloop-entry/src/windows/",
];

/// Invented files that each break the boundary.
const VIOLATIONS: [(&str, &str); 18] = [
    (
        "Cargo.toml",
        "[workspace.dependencies]\nwindows-sys = \"0\"\nshort = { package = \"windows-sys\", version = \"0\" }",
    ),
    (
        "packages/linked/Cargo.toml",
        "[dependencies]\nwindows-link = \"0\"",
    ),
    (
        "packages/native/Cargo.toml",
        "[dependencies]\nntapi = \"0\"",
    ),
    (
        "packages/older/Cargo.toml",
        "[dependencies]\nwinapi = \"0\"",
    ),
    (
        "packages/other/Cargo.toml",
        "[target.'cfg(windows)'.dev-dependencies]\nwindows-sys = \"0\"",
    ),
    (
        "packages/other/src/bare.rs",
        "unsafe extern { fn GetLastError() -> u32; }",
    ),
    (
        "packages/other/src/block.rs",
        "unsafe extern \"C\" { fn GetLastError() -> u32; }",
    ),
    (
        "packages/other/src/callback.rs",
        "extern \"system\" fn callback(event: u32) -> i32 { 0 }",
    ),
    (
        "packages/other/src/linked.rs",
        "#[link(name = \"kernel32\")] unsafe extern \"system\" { fn GetLastError() -> u32; }",
    ),
    (
        "packages/other/src/raw.rs",
        "use r#windows_sys::Win32::Foundation::HANDLE;",
    ),
    (
        "packages/other/src/target/leaf.rs",
        "use windows_sys::Win32::Foundation::HANDLE;",
    ),
    (
        "packages/other/tests/nested/probe.rs",
        "fn probe() { wrap!({ windows_sys::Win32::Foundation::GetLastError() }); }",
    ),
    (
        "packages/renamed/Cargo.toml",
        "[build-dependencies]\nshort = { package = \"windows-sys\", version = \"0\" }",
    ),
    (
        "packages/spelled/Cargo.toml",
        "[dependencies]\nwindows_sys = \"0\"",
    ),
    (
        "packages/superloop-cli-common/Cargo.toml",
        "[target.'cfg(windows)'.dependencies]\nwindows-sys = { workspace = true }\nwinapi = \"0\"",
    ),
    (
        "packages/superloop-cli-common/src/platform_helper.rs",
        "use windows_sys::Win32::Foundation::HANDLE;",
    ),
    (
        "packages/superloop-entry/Cargo.toml",
        "[target.'cfg(windows)'.dependencies]\nwindows-sys = { workspace = true }\nshort = { package = \"windows-sys\", version = \"0\" }",
    ),
    (
        "packages/wrapped/Cargo.toml",
        "[dependencies]\nwindows = \"0\"",
    ),
];

/// How a file reaches the interface.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reach {
    /// In a form that the permitted places may use.
    Open,
    /// In a form that escapes the search for the crate name, refused everywhere.
    Hidden,
}

/// Whether the tokens after `extern` open a foreign block or name the calling
/// convention of the Windows system interface.
fn binds_foreign(following: &[TokenTree]) -> bool {
    match following {
        [TokenTree::Literal(convention), ..] if convention.to_string().contains("system") => true,
        [TokenTree::Literal(_), TokenTree::Group(block), ..] | [TokenTree::Group(block), ..] => {
            block.delimiter() == Delimiter::Brace
        }
        _ => false,
    }
}

fn source_reaches_interface(stream: TokenStream) -> bool {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    tokens
        .iter()
        .enumerate()
        .any(|(position, token)| match token {
            TokenTree::Group(group) => source_reaches_interface(group.stream()),
            TokenTree::Ident(ident) => {
                let ident = ident.to_string();
                ident.trim_start_matches("r#") == CRATE
                    || (ident == "extern" && binds_foreign(&tokens[position + 1..]))
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => false,
        })
}

/// How a dependency entry reaches the interface. Only `windows-sys` under its own
/// name is open; a renamed one and every other interface crate are hidden.
fn dependency_reach(name: &str, dependency: &toml::Value) -> Option<Reach> {
    let package = dependency
        .get("package")
        .and_then(toml::Value::as_str)
        .unwrap_or(name)
        .replace('_', "-");

    if name == DEPENDENCY && package == DEPENDENCY {
        Some(Reach::Open)
    } else if matches!(package.as_str(), "windows" | "winapi" | "ntapi")
        || package.starts_with("windows-")
    {
        Some(Reach::Hidden)
    } else {
        None
    }
}

fn manifest_reach(text: &str) -> Option<Reach> {
    let manifest: toml::Table = toml::from_str(text).expect("parse manifest");
    // The shared declaration under its own name is no use. A hidden one would
    // pass the interface on to the manifests that inherit it.
    let shared = manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .filter_map(|(name, dependency)| dependency_reach(name, dependency))
        .filter(|reach| *reach == Reach::Hidden);

    dependency_tables::dependency_tables(&manifest)
        .into_iter()
        .flatten()
        .filter_map(|(name, dependency)| dependency_reach(name, dependency))
        .chain(shared)
        .max()
}

fn visit(directory: &Path, relative: &str, found: &mut BTreeMap<String, Reach>) {
    for entry in fs::read_dir(directory).expect("read source directory") {
        let entry = entry.expect("read source entry");
        let name = entry.file_name().into_string().expect("source name");
        let relative = format!("{relative}/{name}");
        let kind = entry.file_type().expect("source entry type");

        if kind.is_dir() {
            // Build output lies directly below a package. Deeper, the name is a module.
            if name != "target" || relative.matches('/').count() != 2 {
                visit(&entry.path(), &relative, found);
            }
            continue;
        }
        let read = || fs::read_to_string(entry.path()).expect("read source");
        let reach = if name == "Cargo.toml" {
            manifest_reach(&read())
        } else if entry.path().extension().is_some_and(|kind| kind == "rs") {
            let source = read();
            ((source.contains(CRATE) || source.contains("extern"))
                && source_reaches_interface(
                    TokenStream::from_str(&source).expect("tokenize source"),
                ))
            .then_some(Reach::Open)
        } else {
            None
        };
        if let Some(reach) = reach {
            found.insert(relative, reach);
        }
    }
}

/// Every manifest and package source below `root` that reaches the interface.
fn places_reaching_interface(root: &Path) -> BTreeMap<String, Reach> {
    let mut found = BTreeMap::new();
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read root manifest");
    if let Some(reach) = manifest_reach(&manifest) {
        found.insert("Cargo.toml".to_owned(), reach);
    }
    visit(&root.join("packages"), "packages", &mut found);
    found
}

fn violations(found: &BTreeMap<String, Reach>) -> Vec<&str> {
    found
        .iter()
        .filter(|(path, reach)| {
            **reach == Reach::Hidden || !PERMITTED.iter().any(|place| path.starts_with(place))
        })
        .map(|(path, _)| path.as_str())
        .collect()
}

/// Every Rust source and manifest that reaches the Windows system interface belongs
/// to the platform layer or to the entry service, and each of these permitted
/// places reaches it.
///
/// # Panics
///
/// Panics only when this checkout cannot be read or parsed, when another place
/// reaches the interface, or when a permitted place reaches it no longer.
///
/// ´claim:platform:the-windows-interface-stays-in-its-two-places´
/// ´test:integration:the-windows-interface-stays-in-its-two-places´
#[test]
fn the_windows_interface_stays_in_its_two_places() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = places_reaching_interface(&root);

    assert_eq!(violations(&found), Vec::<&str>::new());
    for place in PERMITTED {
        assert!(
            found.keys().any(|path| path.starts_with(place)),
            "permitted place without a use: {place}"
        );
    }
}

/// The measurement finds the interface in code, in own foreign bindings, in every
/// kind of dependency table, and behind a renamed dependency or another interface
/// crate even in a permitted manifest; it passes over comments, string literals,
/// build output and the workspace declaration under its own name.
///
/// # Panics
///
/// Panics only when the probe tree cannot be written, or when an invented violation
/// is missed or a permitted or harmless file is refused.
///
/// ´claim:platform:invented-violations-are-found-in-a-probe-tree´
/// ´test:integration:invented-violations-are-found-in-a-probe-tree´
#[test]
fn invented_violations_are_found_in_a_probe_tree() {
    let probe = tempfile::tempdir_in(temporary_root::temporary_root()).expect("probe tree");
    let write = |path: &str, text: &str| {
        let path = probe.path().join(path);
        fs::create_dir_all(path.parent().expect("probe directory")).expect("probe directory");
        fs::write(path, text).expect("probe file");
    };

    write(
        "Cargo.toml",
        "[workspace.dependencies]\nwindows-sys = \"0\"\n",
    );
    write(
        "packages/superloop-cli-common/src/platform/leaf.rs",
        "use windows_sys::Win32::Foundation::HANDLE;",
    );
    write(
        "packages/superloop-entry/Cargo.toml",
        "[target.'cfg(windows)'.dependencies]\nwindows-sys = { workspace = true }",
    );
    write(
        "packages/harmless/src/lib.rs",
        "// windows_sys\nconst NAME: &str = \"windows_sys\";",
    );
    write(
        "packages/harmless/src/exported.rs",
        "extern crate std; pub extern \"C\" fn exported() {}",
    );
    write(
        "packages/harmless/target/generated.rs",
        "use windows_sys::Win32::Foundation::HANDLE;",
    );
    write(
        "packages/harmless/Cargo.toml",
        "[package]\nname = \"harmless\"\ndescription = \"windows-sys\"",
    );
    assert_eq!(
        violations(&places_reaching_interface(probe.path())),
        Vec::<&str>::new()
    );

    for (path, text) in VIOLATIONS {
        write(path, text);
    }
    // A renamed dependency hides this use, so the manifest itself is the violation.
    write(
        "packages/superloop-entry/src/main.rs",
        "use short::Win32::Foundation::HANDLE;",
    );
    assert_eq!(
        violations(&places_reaching_interface(probe.path())),
        VIOLATIONS.map(|(path, _)| path)
    );
}
