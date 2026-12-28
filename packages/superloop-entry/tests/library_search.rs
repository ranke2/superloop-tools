//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`programs_import_from_the_system_folder_only`] |  | — |
//! | [`programs_embed_a_manifest_for_the_rights_of_the_caller`] |  | — |
//! | [`finished_program_refuses_the_service_strength`] |  | — |
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Directory entries of the import table, the resources, the load configuration and the
/// delayed import table.
const IMPORTS: usize = 1;
const RESOURCES: usize = 2;
const LOAD_CONFIGURATION: usize = 10;
const DELAYED_IMPORTS: usize = 13;

/// Resource type of a manifest, and the number under which the loader reads the one of
/// a program.
const MANIFEST: usize = 24;
const OF_PROGRAM: usize = 1;

const PROGRAMS: [&str; 2] = [
    env!("CARGO_BIN_EXE_superloop-entry"),
    env!("CARGO_BIN_EXE_superloop-entry-measure"),
];

/// 64-bit program file.
struct Image(Vec<u8>);

impl Image {
    fn u16(&self, offset: usize) -> u16 {
        let bytes = self.0[offset..offset + 2].try_into().expect("two bytes");
        u16::from_le_bytes(bytes)
    }

    fn u32(&self, offset: usize) -> usize {
        let bytes = self.0[offset..offset + 4].try_into().expect("four bytes");
        usize::try_from(u32::from_le_bytes(bytes)).expect("offset")
    }

    /// Offset of the header after the signature.
    fn header(&self) -> usize {
        let signature = self.u32(0x3C);
        assert_eq!(self.0[signature..signature + 4], *b"PE\0\0");
        signature + 4
    }

    /// File offset of a loaded address.
    fn offset(&self, address: usize) -> usize {
        let header = self.header();
        let sections = header + 20 + usize::from(self.u16(header + 16));
        (0..usize::from(self.u16(header + 2)))
            .map(|index| sections + index * 40)
            .find_map(|section| {
                let within = address.checked_sub(self.u32(section + 12))?;
                (within < self.u32(section + 16)).then(|| self.u32(section + 20) + within)
            })
            .expect("address in a section")
    }

    /// File offset of a table; `None` when the program has none.
    fn table(&self, index: usize) -> Option<usize> {
        let optional = self.header() + 20;
        assert_eq!(self.u16(optional), 0x20B, "64-bit program");
        let address = self.u32(optional + 112 + index * 8);
        (address != 0).then(|| self.offset(address))
    }

    /// Names of the libraries in the import table.
    fn imports(&self) -> Vec<String> {
        let table = self.table(IMPORTS).expect("import table");
        (table..self.0.len())
            .step_by(20)
            .map(|entry| self.u32(entry + 12))
            .take_while(|name| *name != 0)
            .map(|name| {
                let start = self.offset(name);
                let name = self.0[start..].split(|byte| *byte == 0).next();
                String::from_utf8(name.expect("name").to_vec()).expect("text")
            })
            .collect()
    }

    /// Value of the entry with the number `wanted` in the resource folder at `folder`;
    /// `None` takes the first entry.
    fn resource_entry(&self, folder: usize, wanted: Option<usize>) -> Option<usize> {
        let named = usize::from(self.u16(folder + 12));
        let count = named + usize::from(self.u16(folder + 14));
        (0..count)
            .map(|index| folder + 16 + index * 8)
            .find(|entry| wanted.is_none_or(|wanted| self.u32(*entry) == wanted))
            .map(|entry| self.u32(entry + 4))
    }

    /// Manifest that the loader takes for the program.
    fn manifest(&self) -> Option<&str> {
        // The highest bit of a value marks a folder.
        const FOLDER: usize = 0x8000_0000;
        let root = self.table(RESOURCES)?;
        let kind = self.resource_entry(root, Some(MANIFEST))? - FOLDER;
        let number = self.resource_entry(root + kind, Some(OF_PROGRAM))? - FOLDER;
        let language = self.resource_entry(root + number, None)?;
        let start = self.offset(self.u32(root + language));
        let length = self.u32(root + language + 4);
        std::str::from_utf8(&self.0[start..start + length]).ok()
    }
}

/// A library beside a program must never load, because setup and measurement start
/// with administrator rights from a folder that their owner can write.
///
/// ´test:integration:programs-import-from-the-system-folder-only´
#[test]
fn programs_import_from_the_system_folder_only() {
    let root = PathBuf::from(std::env::var_os("SystemRoot").expect("system root"));
    let system = root.join("System32");
    for program in PROGRAMS {
        let image = Image(std::fs::read(Path::new(program)).expect("program file"));
        let imports = image.imports();
        assert_ne!(imports, Vec::<String>::new());
        for library in imports {
            // The system resolves names of this form without a file.
            let resolved = library.to_ascii_lowercase().starts_with("api-ms-win-");
            assert!(resolved || system.join(&library).is_file(), "{library}");
        }
        assert_eq!(image.table(DELAYED_IMPORTS), None);
        let configuration = image.table(LOAD_CONFIGURATION).expect("configuration");
        // `DependentLoadFlags` holds `LOAD_LIBRARY_SEARCH_SYSTEM32`.
        assert_eq!(image.u16(configuration + 78), 0x800);
    }
}

/// Without a manifest the loader heeds a `.local` item beside the program, and Windows
/// guesses from the name whether a program needs administrator rights.
///
/// ´claim:entry:both-programs-carry-their-own-manifest´
/// ´test:integration:programs-embed-a-manifest-for-the-rights-of-the-caller´
#[test]
fn programs_embed_a_manifest_for_the_rights_of_the_caller() {
    for program in PROGRAMS {
        let image = Image(std::fs::read(Path::new(program)).expect("program file"));
        let manifest = image.manifest().expect("manifest");
        assert_eq!(manifest.matches("requestedExecutionLevel").count(), 1);
        // A manifest with a broken attribute keeps the program from starting at all.
        assert!(manifest.contains(" level='asInvoker' "), "{manifest}");
    }
}

/// The digest belongs to no file, so no failure of the refusal could reach the question
/// for administrator rights.
///
/// ´test:integration:finished-program-refuses-the-service-strength´
#[test]
fn finished_program_refuses_the_service_strength() {
    const REFUSED: &str = "superloop-entry: host-unsupported: the service strength is not offered: a measurement found administrator rights behind its logon; use --strength lock or --strength owner\n";
    let digest = "0".repeat(64);
    for words in [
        &["setup", "--expect", &digest][..],
        &["service"],
        &["exposure", "example-loop"],
        &["enter", "example-loop", "--", "absent-program"],
        &["area", "create", "example-loop"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_superloop-entry"))
            .args(words)
            .stdin(Stdio::null())
            .output()
            .expect("program");
        assert_eq!(output.status.code(), Some(2), "{words:?}");
        assert_eq!(output.stdout, b"", "{words:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            REFUSED,
            "{words:?}"
        );
    }
}
