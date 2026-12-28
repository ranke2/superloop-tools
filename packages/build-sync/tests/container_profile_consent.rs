// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Torrust project contributors

//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`no_ordinary_test_creates_a_container_profile`] | platform | Every function that leads to the creation of a container profile is a test left out of ordinary runs with a reason that names the profile, a listed carrier, or a listed caller whose named way ends before the creation; the system call stands in its two files, and no list has a dead row. |
//! | [`unmarked_profile_tests_are_found_in_a_probe_tree`] | platform | The measurement finds an unmarked test, one with another reason, one behind a carrier, a marked test or the word of a program, one behind another name of a module, a type or a function, an example that runs, a way that a row does not name, a third place of the system call and dead rows; it passes over marked tests, listed ways, comments and string literals. |

//! Consent for container profiles.
//!
//! A container profile is an entry in the account of the person who runs the tests. A
//! test that creates one carries `#[ignore = "creates a container profile in the user's
//! account"]`, or another reason with the words `container profile`, and runs only with
//! that person's consent.
//!
//! The measurement reads the source as tokens and follows calls backwards from the system
//! call, through [`CARRIERS`]. It reads the examples in the documentation as well, because
//! an ordinary run starts them. Starting a confined process needs an existing profile and
//! creates none, so such a start is not followed. What the source text does not show stays
//! unseen:
//!
//! - A way through another process, except by a word of [`STARTERS`] or by the name of a
//!   marked test, each written out in a text. A function that has such a word needs a row;
//!   its callers are not followed. A child that runs all ignored tests, or those that a
//!   part of a name selects, is not found, nor is this test program started again with
//!   words that another function gives.
//! - Types. A method counts by its name in every file that names its type, imports from its
//!   module or belongs to it, and a method of a trait by the name of the type that has it.
//!   A call on a value from elsewhere, and one through a generic function, are not found.
//! - A free carrier handed on as a value in a function that gives the same name to a
//!   variable, one imported through `super` into a file with another function of its name,
//!   code that a macro composes, a text put together from parts, and the system call looked
//!   up by a text.
//! - Calls from another package, except those of [`SHARED`].
//! - Whether a reason in [`CHECKED`] still holds. A changed function needs a new reading.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};

#[path = "support/temporary_root.rs"]
mod temporary_root;

/// The system call that creates a container profile.
const SYSTEM_CALL: &str = "CreateAppContainerProfile";

/// The public function around it, which every package can call.
const SHARED: &str = "ensure_profile";

/// The words that the reason of an ignored test has to contain.
const REASON: &str = "container profile";

/// The name of the tokens of a file that belong to no function.
const OUTSIDE: &str = "(outside a function)";

/// The name of an example in the documentation, which stands behind the name of its file.
const EXAMPLE: &str = "(example)";

// Put together from parts, because this file is measured as well.
const HELPER_WORD: &str = concat!("_container", "-helper");
const WORKER_PROGRAM: &str = concat!("CARGO_BIN_EXE", "_worker-run");
const MEASURE_PROGRAM: &str = concat!("CARGO_BIN_EXE", "_superloop-entry-measure");

/// The words by which a function starts a program that can create a profile.
const STARTERS: [&str; 3] = [HELPER_WORD, WORKER_PROGRAM, MEASURE_PROGRAM];

/// The two files that make the system call.
const CREATORS: [&str; 2] = [CONFINE, COORDINATOR];

const CONFINE: &str = "packages/superloop-cli-common/src/platform/confine.rs";
const COORDINATOR: &str = "packages/superloop-entry/src/windows/measure/coordinator.rs";
const MEASURE: &str = "packages/superloop-entry/src/windows/measure/mod.rs";
const WORKER_APP: &str = "packages/run-worker/src/windows/app.rs";
const WORKER_RUN: &str = "packages/run-worker/src/bin/worker-run.rs";
const WORKER_TESTS: &str = "packages/run-worker/tests/windows_worker.rs";
const HELPER: &str = "packages/superloop-lane/src/container_helper_windows.rs";
const HELPER_TESTS: &str = "packages/superloop-lane/src/container_helper_windows_tests.rs";
const LAUNCH_TESTS: &str = "packages/superloop-lane/src/launch/start_windows_tests.rs";
const UNIX_HELPER_TESTS: &str = "packages/superloop-lane/src/tests/helper_service.rs";
const UNIX_LAUNCH_TESTS: &str = "packages/superloop-lane/src/tests/launch.rs";
const BOX_ENTRY: &str = "packages/superloop-lane/src/box_entry_windows.rs";

/// A function by its file and its name, with the reason for its place in a list.
struct Row {
    file: &'static str,
    /// `Type::name` for a function of a type.
    function: &'static str,
    /// The only way that a row of [`CHECKED`] permits: the name of a carrier, or the word
    /// of the source that starts another process.
    way: Option<&'static str>,
    reason: &'static str,
}

const fn carries(file: &'static str, function: &'static str, reason: &'static str) -> Row {
    Row {
        file,
        function,
        way: None,
        reason,
    }
}

/// A way that only the Unix build has. The system call is one of Windows.
const fn on_unix(file: &'static str, function: &'static str, way: &'static str) -> Row {
    ends(file, function, way, "only the Unix build has it")
}

const fn ends(
    file: &'static str,
    function: &'static str,
    way: &'static str,
    reason: &'static str,
) -> Row {
    Row {
        file,
        function,
        way: Some(way),
        reason,
    }
}

/// The functions that may lead to a profile and are no tests. Their callers are followed.
const CARRIERS: &[Row] = &[
    carries(CONFINE, "create_profile", "wraps the system call"),
    carries(CONFINE, SHARED, "the shared operation"),
    carries(WORKER_APP, "ProcessHost::admit", "`worker-run launch`"),
    carries(WORKER_RUN, "run", "hands the real host to the commands"),
    carries(WORKER_RUN, "main", "the program `worker-run`"),
    carries(WORKER_TESTS, "Fixture::start", "test helper"),
    carries(WORKER_TESTS, "Fixture::run", "test helper"),
    carries(WORKER_TESTS, "assert_separated", "test helper"),
    carries(WORKER_TESTS, "assert_no_descendant", "test helper"),
    carries(HELPER, "PreparedWorker::start", "starts a run's worker"),
    carries(HELPER, "Service::serve", "serves the attempts of a run"),
    carries(HELPER, "command", "answers the word of the helper"),
    carries(
        "packages/superloop-lane/src/main_windows.rs",
        "run",
        "answers the words of `superloop-lane`",
    ),
    carries(
        "packages/superloop-lane/src/main.rs",
        "main",
        "the program `superloop-lane`",
    ),
    carries(BOX_ENTRY, "measure", "test helper"),
    carries(BOX_ENTRY, "try_from_another_container", "test helper"),
    carries(
        "packages/superloop-lane/tests/windows_vendor_container.rs",
        "Profile::create",
        "test helper",
    ),
    carries(COORDINATOR, "Container::create", "wraps the system call"),
    carries(COORDINATOR, "Lead::with_container", "step of a measurement"),
    carries(
        COORDINATOR,
        "Lead::enter_contained",
        "step of a measurement",
    ),
    carries(COORDINATOR, "Lead::weaken_mark", "step of a measurement"),
    carries(
        COORDINATOR,
        "Lead::try_wrong_callers",
        "step of a measurement",
    ),
    carries(COORDINATOR, "Lead::measure", "asks all steps"),
    carries(
        COORDINATOR,
        "Lead::follow_helper",
        "measures after the setup",
    ),
    carries(COORDINATOR, "Lead::lead_helper", "leads a run"),
    carries(COORDINATOR, "Lead::with_helper", "leads a run"),
    carries(COORDINATOR, "run", "leads a run"),
    carries(
        COORDINATOR,
        "led_by",
        "test helper, whose messages decide whether the steps run",
    ),
    carries(MEASURE, "execute", "runs the part that the arguments name"),
    carries(MEASURE, "run", "the measuring program"),
    carries(
        "packages/superloop-entry/src/measure_main.rs",
        "main",
        "the measuring program",
    ),
];

/// The callers of a carrier, and the functions that start a program by its word, whose way
/// ends before the creation. They are not followed, so a helper with an open end belongs in
/// [`CARRIERS`]. Another way out of the same function needs a row of its own.
const CHECKED: &[Row] = &[
    ends(
        COORDINATOR,
        "silent_helper_leaves_three_unknown_items",
        "led_by",
        "its messages deny the setup or omit it, and the steps run only after a setup that succeeded",
    ),
    ends(
        COORDINATOR,
        "silent_helper_leaves_three_unknown_items",
        "Lead::lead_helper",
        "it gives a refusal in place of the helper",
    ),
    ends(
        "packages/run-worker/src/windows/app_tests.rs",
        "windows_inner_commands_refuse_a_process_outside_the_loop",
        "ProcessHost::admit",
        "the real host refuses in `enter`, because the test process carries no mark of the loop",
    ),
    ends(
        "packages/run-worker/src/windows/app_tests.rs",
        "windows_host_opens_the_stated_home_as_an_area",
        "ProcessHost::admit",
        "it asks the real host only for the home of the loop",
    ),
    ends(
        HELPER,
        "Attempt::drive",
        "PreparedWorker::start",
        "the `start` that it calls is the one of `StreamWorkers`, which starts threads",
    ),
    ends(
        HELPER_TESTS,
        "windows_helper_serves_no_run_without_a_living_launcher",
        "Service::serve",
        "`pinned` refuses the absent launcher before the channel and the worker",
    ),
    ends(
        HELPER_TESTS,
        "windows_helper_command_refuses_other_words",
        "command",
        "the words are refused, and fit ones end at the absent stop event before the service",
    ),
    ends(
        "packages/run-worker/tests/windows_refusal.rs",
        "refused",
        WORKER_PROGRAM,
        "the program runs in an empty profile folder and refuses the absent registry",
    ),
    ends(
        "packages/superloop-lane/tests/windows_refusals.rs",
        "windows_lane_helper_words_refuse_unfit_operands",
        HELPER_WORD,
        "the operands are refused with `helper-usage`",
    ),
    ends(
        LAUNCH_TESTS,
        "windows_launch_records_a_helper_that_ends_early",
        "current_exe",
        "the started test program knows no helper words and ends at once",
    ),
    ends(
        LAUNCH_TESTS,
        "windows_launch_names_the_client_of_its_driver",
        "current_exe",
        "the started test program knows no helper words and ends at once",
    ),
    ends(
        "packages/superloop-entry/tests/library_search.rs",
        OUTSIDE,
        MEASURE_PROGRAM,
        "the tests read the program file and start nothing",
    ),
    ends(HELPER, OUTSIDE, HELPER_WORD, "the usage message"),
    ends(
        LAUNCH_TESTS,
        "windows_whole_start_reaches_its_client",
        HELPER_WORD,
        "the word is a row in the answer table of a stand-in that takes the helper's place",
    ),
    ends(
        "packages/superloop-lane/src/launch/start_windows.rs",
        "helper_argv",
        HELPER_WORD,
        "it only writes the words, and its callers name the program",
    ),
    ends(
        "packages/superloop-lane/src/main_windows.rs",
        "windows_refusals_cover_every_private_word",
        HELPER_WORD,
        "it compares the words of the source",
    ),
    on_unix(
        "packages/run-worker/tests/mail_anchors.rs",
        "binary",
        WORKER_PROGRAM,
    ),
    on_unix(
        "packages/run-worker/tests/settings_contract.rs",
        "private_reader_keeps_unverified_driver_path_literal",
        WORKER_PROGRAM,
    ),
    on_unix(
        "packages/superloop-lane/src/container_entry.rs",
        "serve",
        HELPER_WORD,
    ),
    on_unix(
        "packages/superloop-lane/src/launch.rs",
        "helper_argv",
        HELPER_WORD,
    ),
    on_unix(
        "packages/superloop-lane/src/launch/settle.rs",
        "launch_after_public_settle",
        HELPER_WORD,
    ),
    on_unix("packages/superloop-lane/src/main.rs", "run", HELPER_WORD),
    on_unix(UNIX_HELPER_TESTS, "start", HELPER_WORD),
    on_unix(UNIX_HELPER_TESTS, "built_helper_choice", HELPER_WORD),
    on_unix(
        UNIX_LAUNCH_TESTS,
        "full_launch_preview_fixture",
        HELPER_WORD,
    ),
    on_unix(
        UNIX_LAUNCH_TESTS,
        "helper_start_failure_windows",
        HELPER_WORD,
    ),
    on_unix(
        UNIX_LAUNCH_TESTS,
        "refresh_during_changing_launch",
        HELPER_WORD,
    ),
    on_unix(
        "packages/superloop-lane/tests/container_anchors.rs",
        "container_helper_enters_with_held_root_files",
        HELPER_WORD,
    ),
    on_unix(
        "packages/superloop-lane/tests/support/resume_host_fixture.rs",
        "Host::helper_preflights",
        HELPER_WORD,
    ),
    on_unix(
        "packages/superloop-lane/tests/support/resume_host_refusals.rs",
        OUTSIDE,
        HELPER_WORD,
    ),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Test,
    /// A test with an `ignore` attribute that gives [`REASON`].
    Marked,
    Other,
}

impl Kind {
    fn of(attributes: &[Group]) -> Self {
        let attributes: Vec<Vec<String>> = attributes
            .iter()
            .map(|attribute| words_of(attribute.stream()))
            .collect();
        let consents = |words: &Vec<String>| {
            words.first().is_some_and(|word| word == "ignore")
                && words.iter().any(|word| word.contains(REASON))
        };
        if !attributes.iter().any(|words| words == &["test"]) {
            Self::Other
        } else if attributes.iter().any(consents) {
            Self::Marked
        } else {
            Self::Test
        }
    }
}

/// One function of a source file.
struct Function {
    name: String,
    /// The type of the `impl` or `trait` block around it.
    owner: Option<String>,
    /// Whether that block implements a trait.
    of_trait: bool,
    /// Whether code outside its module and the modules below can name it.
    open: bool,
    kind: Kind,
    words: Vec<String>,
}

impl Function {
    /// Tokens that belong to no function, as a function.
    const fn of_words(name: String, kind: Kind, words: Vec<String>) -> Self {
        Self {
            name,
            owner: None,
            of_trait: false,
            open: false,
            kind,
            words,
        }
    }

    /// The name without its type.
    fn plain(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(&self.name)
    }

    fn says(&self, word: &str) -> bool {
        self.words.iter().any(|known| known == word)
    }

    /// Whether the function gives one of the names to a parameter or a variable.
    fn rebinds(&self, names: &[String]) -> bool {
        let words = &self.words;
        let is_name = |at: usize| words.get(at).is_some_and(|word| names.contains(word));
        let word = |at: usize| words.get(at).map_or("", String::as_str);
        let body = words.iter().position(|word| word == "{").unwrap_or(0);
        (0..words.len()).any(|at| {
            let pattern_end = match word(at) {
                "let" => "=",
                "for" => "in",
                _ => "",
            };
            let pattern = words[at..]
                .iter()
                .take_while(|word| !pattern_end.is_empty() && *word != pattern_end && *word != ";");
            let mut after = at + 1;
            while word(after) == ")" {
                after += 1;
            }
            pattern.into_iter().any(|word| names.contains(word))
                || (is_name(at)
                    && ((at < body && word(at + 1) == ":" && word(at + 2) != ":")
                        || (word(after) == "=" && word(after + 1) == ">")
                        || (at > 0
                            && word(at - 1) == "|"
                            && matches!(word(at + 1), "|" | "," | ":"))))
        })
    }
}

struct Source {
    path: String,
    words: Vec<String>,
    functions: Vec<Function>,
    /// The words of each import.
    imports: Vec<Vec<String>>,
    /// The new names that imports and type aliases give, with the names that they stand for.
    aliases: Vec<(String, String)>,
    /// The files that the file declares as modules by a path, with the names of the modules.
    modules: Vec<(String, String)>,
}

impl Source {
    fn says(&self, word: &str) -> bool {
        self.words.iter().any(|known| known == word)
    }

    /// Whether the file declares `name` as an item of this kind.
    fn declares(&self, kind: &str, name: &str) -> bool {
        self.words
            .windows(2)
            .any(|pair| pair[0] == kind && pair[1] == name)
    }
}

/// The path of a file as a module. The root of a library or a program is its folder.
fn module_path(path: &str) -> &str {
    let path = path.trim_end_matches(".rs");
    ["/mod", "/lib", "/main"]
        .iter()
        .find_map(|root| path.strip_suffix(root))
        .unwrap_or(path)
}

/// The names that a file has as a module without a path of its own. A file for one host can
/// have the name of its counterpart, and other programs call a library by its package.
fn file_names(path: &str) -> Vec<String> {
    if path.ends_with("/src/lib.rs") {
        let package = package(path).rsplit('/').next().unwrap_or_default();
        return vec![package.replace('-', "_")];
    }
    let name = module_path(path).rsplit('/').next().unwrap_or_default();
    vec![
        name.to_owned(),
        name.trim_end_matches("_windows").to_owned(),
    ]
}

/// The folder of a package, from the path of one of its files.
fn package(path: &str) -> &str {
    let end = path.match_indices('/').nth(1).map(|(end, _)| end);
    end.map_or(path, |end| &path[..end])
}

/// The path `relative`, as seen from the folder `folder`.
fn joined(folder: &str, relative: &str) -> String {
    let mut parts: Vec<&str> = folder.split('/').collect();
    for part in relative.split('/') {
        match part {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// The folder of a file.
fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// The content of a string literal.
fn unquoted(literal: &str) -> String {
    let literal = literal.trim_start_matches('r').trim_matches('#');
    let literal = literal.strip_prefix('"').unwrap_or(literal);
    let literal = literal.strip_suffix('"').unwrap_or(literal);
    literal
        .replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\\"", "\"")
}

/// The words of each statement that begins with `keyword`, without its end.
fn statements<'a>(words: &'a [String], keyword: &str) -> Vec<&'a [String]> {
    words
        .iter()
        .enumerate()
        .filter(|(_, word)| *word == keyword)
        .map(|(start, _)| {
            let statement = &words[start..];
            let end = statement.iter().position(|word| word == ";");
            &statement[..end.unwrap_or(statement.len())]
        })
        .collect()
}

/// The new names of a file, with the names that they stand for.
fn aliases(words: &[String]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for import in statements(words, "use") {
        for at in 1..import.len().saturating_sub(1) {
            if import[at] != "as" || import[at + 1] == "_" {
                continue;
            }
            let mut name = at - 1;
            if import[name] == "self" {
                // `path::{…, self as new}` renames the module before the braces.
                let mut depth = 0_usize;
                while name > 0 && (depth > 0 || import[name] != "{") {
                    match import[name].as_str() {
                        "}" => depth += 1,
                        "{" => depth -= 1,
                        _ => {}
                    }
                    name -= 1;
                }
                name = name.saturating_sub(3);
            }
            found.push((import[at + 1].clone(), import[name].clone()));
        }
    }
    for alias in statements(words, "type") {
        if let (Some(new), Some(equals)) = (alias.get(1), alias.iter().position(|word| word == "="))
            && let (Some(old), _) = implemented(&alias[equals + 1..])
        {
            found.push((new.clone(), old));
        }
    }
    found
}

/// The files that a file declares as modules by a path, with the names of the modules.
fn declared_modules(path: &str, words: &[String]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for at in 0..words.len() {
        if words[at] != "path" || words.get(at + 1).is_none_or(|word| word != "=") {
            continue;
        }
        let Some(file) = words.get(at + 2).filter(|word| word.ends_with('"')) else {
            continue;
        };
        // Other attributes and the visibility can stand between the path and the module.
        let Some(module) = words[at..]
            .iter()
            .position(|word| matches!(word.as_str(), "mod" | ";" | "{"))
            .filter(|end| words[at + end] == "mod")
            .and_then(|end| words.get(at + end + 1))
        else {
            continue;
        };
        // Within a module in braces, the path starts at the folder of the modules.
        for base in [folder(path), module_path(path)] {
            found.push((joined(base, &unquoted(file)), module.clone()));
        }
    }
    found
}

/// Write the tokens in a row, groups with their delimiters.
fn flatten(stream: TokenStream, words: &mut Vec<String>) {
    for token in stream {
        match token {
            TokenTree::Group(group) => {
                let (open, close) = match group.delimiter() {
                    Delimiter::Parenthesis => ("(", ")"),
                    Delimiter::Brace => ("{", "}"),
                    Delimiter::Bracket => ("[", "]"),
                    Delimiter::None => ("", ""),
                };
                words.push(open.to_owned());
                flatten(group.stream(), words);
                words.push(close.to_owned());
            }
            token => {
                let word = token.to_string();
                words.push(match (&token, word.strip_prefix("r#")) {
                    (TokenTree::Ident(_), Some(name)) => name.to_owned(),
                    _ => word,
                });
            }
        }
    }
}

fn words_of(stream: TokenStream) -> Vec<String> {
    let mut words = Vec::new();
    flatten(stream, &mut words);
    words
}

/// The type of an `impl` header, and whether the block implements a trait.
fn implemented(header: &[String]) -> (Option<String>, bool) {
    let mut depth = 0_usize;
    let mut names = Vec::new();
    for (position, word) in header.iter().enumerate() {
        match word.as_str() {
            "<" => depth += 1,
            ">" if position == 0 || header[position - 1] != "-" => depth = depth.saturating_sub(1),
            "where" if depth == 0 => break,
            word if depth == 0 && word.starts_with(|first: char| first.is_alphabetic()) => {
                names.push(word);
            }
            _ => {}
        }
    }
    (
        names.last().map(|name| (*name).to_owned()),
        names.contains(&"for"),
    )
}

/// Collects the functions of one file.
#[derive(Default)]
struct Reader {
    functions: Vec<Function>,
    outside: Vec<String>,
}

impl Reader {
    /// Read the items of a module, of a block with functions, or of a macro call.
    fn items(&mut self, stream: TokenStream, owner: Option<&str>, of_trait: bool) {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        let end_of = |from: usize| {
            let end = tokens[from..].iter().position(|token| match token {
                TokenTree::Group(group) => group.delimiter() == Delimiter::Brace,
                TokenTree::Punct(mark) => mark.as_char() == ';',
                _ => false,
            });
            end.map_or(tokens.len() - 1, |end| from + end)
        };
        let part = |from: usize, end: usize| words_of(tokens[from..end].iter().cloned().collect());
        let mut attributes: Vec<Group> = Vec::new();
        let mut open = false;
        let mut position = 0;
        while position < tokens.len() {
            let following = tokens.get(position + 1);
            match &tokens[position] {
                TokenTree::Punct(mark) if mark.as_char() == '#' => {
                    // `#[…]`, or `#![…]` for the whole file.
                    let inner =
                        matches!(following, Some(TokenTree::Punct(mark)) if mark.as_char() == '!');
                    let place = position + 1 + usize::from(inner);
                    if let Some(TokenTree::Group(attribute)) = tokens.get(place) {
                        if !inner {
                            attributes.push(attribute.clone());
                        }
                        position = place;
                    }
                }
                TokenTree::Punct(mark) => {
                    if mark.as_char() == ';' {
                        attributes.clear();
                        open = false;
                    }
                }
                TokenTree::Ident(word) if word == "use" => {
                    while !matches!(&tokens[position], TokenTree::Punct(mark) if mark.as_char() == ';')
                        && position + 1 < tokens.len()
                    {
                        position += 1;
                    }
                    attributes.clear();
                    open = false;
                }
                TokenTree::Ident(word)
                    if word == "fn" && matches!(following, Some(TokenTree::Ident(_))) =>
                {
                    let end = end_of(position);
                    let name = part(position + 1, position + 2).remove(0);
                    let kind = Kind::of(&std::mem::take(&mut attributes));
                    self.functions.push(Function {
                        name: owner
                            .map_or_else(|| name.clone(), |owner| format!("{owner}::{name}")),
                        owner: owner.map(str::to_owned),
                        of_trait,
                        open: open || of_trait,
                        kind,
                        words: part(position + 2, end + 1),
                    });
                    open = false;
                    position = end;
                }
                TokenTree::Ident(word) if word == "impl" || word == "trait" => {
                    let end = end_of(position);
                    let header = part(position + 1, end);
                    let (owner, of_trait) = if word == "impl" {
                        implemented(&header)
                    } else {
                        (header.first().cloned(), false)
                    };
                    if let TokenTree::Group(block) = &tokens[end] {
                        self.items(block.stream(), owner.as_deref(), of_trait);
                    }
                    attributes.clear();
                    open = false;
                    position = end;
                }
                TokenTree::Group(group) => {
                    self.items(group.stream(), owner, of_trait);
                    if group.delimiter() == Delimiter::Brace {
                        attributes.clear();
                        open = false;
                    }
                }
                token => {
                    open |= matches!(token, TokenTree::Ident(word) if word == "pub");
                    flatten(token.clone().into(), &mut self.outside);
                }
            }
            position += 1;
        }
    }
}

/// The documentation in a file, one text for each item. `included` reads a file by the path
/// that an `include_str!` gives.
fn documentation(words: &[String], included: impl Fn(&str) -> String) -> Vec<String> {
    let word = |at: usize| words.get(at).map_or("", String::as_str);
    let mut texts = vec![String::new()];
    let mut at = 0;
    while at < words.len() {
        let bracket = at + 1 + usize::from(word(at + 1) == "!");
        if word(at) != "#" || word(bracket) != "[" {
            if texts.last().is_some_and(|text| !text.is_empty()) {
                texts.push(String::new());
            }
            at += 1;
            continue;
        }
        let mut depth = 0_usize;
        let end = words[bracket..].iter().position(|word| {
            match word.as_str() {
                "[" => depth += 1,
                "]" => depth -= 1,
                _ => {}
            }
            depth == 0
        });
        let end = end.map_or(words.len(), |end| bracket + end);
        let attribute = &words[bracket..end];
        let doc = attribute
            .windows(2)
            .position(|pair| pair[0] == "doc" && pair[1] == "=");
        let literal = doc.and_then(|doc| attribute[doc..].iter().find(|word| word.ends_with('"')));
        if let (Some(literal), Some(text)) = (literal, texts.last_mut()) {
            let content = unquoted(literal);
            if attribute.iter().any(|word| word == "include_str") {
                text.push_str(&included(&content));
            } else {
                for line in content.split('\n') {
                    text.push_str(line.strip_prefix(' ').unwrap_or(line));
                    text.push('\n');
                }
            }
        }
        at = end + 1;
    }
    texts
}

/// Whether an ordinary run compiles and starts a block with this information behind its fence.
fn runs_as_example(information: &str) -> bool {
    let words: Vec<&str> = information
        .split([',', ' ', '\t', '{', '}'])
        .filter(|word| !word.is_empty())
        .collect();
    let known = |word: &&str| {
        ["should_panic", "test_harness", "standalone_crate"].contains(word)
            || word.starts_with("edition")
            || word.starts_with("ignore-")
    };
    !words
        .iter()
        .any(|word| ["ignore", "no_run", "compile_fail"].contains(word))
        && (words.contains(&"rust") || words.iter().all(known))
}

/// The examples of a documentation text that an ordinary run starts: fenced blocks, and
/// indented ones after an empty line.
fn examples(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    // The mark of the open fence, its length, and whether the block runs.
    let mut fence = None;
    let mut code = String::new();
    let mut blank = true;
    for line in text.lines() {
        let bare = line.trim_start_matches([' ', '\t', '>', '-', '*', '+']);
        let mark = if bare.starts_with('~') { '~' } else { '`' };
        let after = bare.trim_start_matches(mark);
        let length = bare.len() - after.len();
        if let Some((open, least, runs)) = fence {
            if mark == open && length >= least && after.trim().is_empty() {
                fence = None;
                if runs {
                    found.push(std::mem::take(&mut code));
                }
                code.clear();
                continue;
            }
        } else if length >= 3 && !after.contains('`') {
            found.push(std::mem::take(&mut code));
            fence = Some((mark, length, runs_as_example(after)));
            continue;
        } else if !(line.starts_with("    ") || line.starts_with('\t'))
            || (code.is_empty() && !blank)
        {
            blank = line.trim().is_empty();
            if !blank {
                found.push(std::mem::take(&mut code));
            }
            continue;
        }
        // A line after `# ` is code that the page does not show.
        let shown = line.trim_start();
        code.push_str(shown.strip_prefix("# ").unwrap_or(shown));
        code.push('\n');
    }
    if fence.is_none_or(|(_, _, runs)| runs) {
        found.push(code);
    }
    found.retain(|code| !code.trim().is_empty());
    found
}

fn source(path: String, words: Vec<String>, functions: Vec<Function>) -> Source {
    Source {
        imports: statements(&words, "use")
            .into_iter()
            .map(<[String]>::to_vec)
            .collect(),
        aliases: aliases(&words),
        modules: declared_modules(&path, &words),
        path,
        words,
        functions,
    }
}

/// Read a file, and each example of its documentation as a file of its own.
fn read_source(root: &Path, path: String) -> Vec<Source> {
    let read = |path: &str| fs::read_to_string(root.join(path)).expect("read source");
    let stream = TokenStream::from_str(&read(&path)).expect("tokenize source");
    let words = words_of(stream.clone());
    let documentation = documentation(&words, |included| read(&joined(folder(&path), included)));
    let mut sources: Vec<Source> = documentation
        .iter()
        .flat_map(|text| examples(text))
        .map(|code| {
            let words = TokenStream::from_str(&code).map_or_else(
                |_| {
                    let words = code.split(|part: char| !part.is_alphanumeric() && part != '_');
                    words.map(str::to_owned).collect()
                },
                words_of,
            );
            let example = Function::of_words(EXAMPLE.to_owned(), Kind::Test, words.clone());
            source(format!("{path} {EXAMPLE}"), words, vec![example])
        })
        .collect();
    let mut reader = Reader::default();
    reader.items(stream, None, false);
    let mut functions = reader.functions;
    functions.push(Function::of_words(
        OUTSIDE.to_owned(),
        Kind::Other,
        reader.outside,
    ));
    sources.push(source(path, words, functions));
    sources
}

/// List every source file below a folder.
fn visit(directory: &Path, relative: &str, paths: &mut Vec<String>) {
    for entry in fs::read_dir(directory).expect("read source directory") {
        let entry = entry.expect("read source entry");
        let name = entry.file_name().into_string().expect("source name");
        let path = format!("{relative}/{name}");
        if entry.file_type().expect("source entry type").is_dir() {
            // Build output lies directly below a package. Deeper, the name is a module.
            if name != "target" || path.matches('/').count() != 2 {
                visit(&entry.path(), &path, paths);
            }
        } else if entry.path().extension().is_some_and(|kind| kind == "rs") {
            paths.push(path);
        }
    }
}

/// Read every source of the workspace, spread over the processors.
fn read_sources(root: &Path) -> Vec<Source> {
    let mut paths = Vec::new();
    visit(&root.join("packages"), "packages", &mut paths);
    let share = std::thread::available_parallelism().map_or(1, usize::from);
    let mut sources: Vec<Source> = std::thread::scope(|scope| {
        let paths = &paths;
        let mut readers = Vec::new();
        for first in 0..share {
            readers.push(scope.spawn(move || {
                let paths = paths.iter().skip(first).step_by(share);
                paths
                    .flat_map(|path| read_source(root, path.clone()))
                    .collect::<Vec<_>>()
            }));
        }
        readers
            .into_iter()
            .flat_map(|reader| reader.join().expect("read sources"))
            .collect()
    });
    sources.sort_by(|left, right| left.path.cmp(&right.path));
    sources
}

/// The sources with what holds across files: new names, and modules under other names.
struct Tree<'a> {
    sources: &'a [Source],
    /// The new names for each name, with the files that give them.
    aliases: BTreeMap<&'a str, Vec<(&'a str, &'a Source)>>,
    /// The file that declares a file as a module by a path, and the name of the module.
    declared: BTreeMap<&'a str, Vec<(&'a str, &'a str)>>,
}

/// A carrier or a marked test, with the names that lead to it.
struct Followed<'a> {
    function: &'a Function,
    home: &'a str,
    /// The files in which its plain name leads to it: its own, and those that import it.
    places: Vec<&'a str>,
    /// The names of these files as modules.
    modules: BTreeSet<String>,
}

/// A followed function as the functions of one file can call it.
struct Target<'a> {
    followed: &'a Followed<'a>,
    /// The names of the function in the calling file, or for a method those of its type.
    names: Vec<String>,
    /// Whether the calling file can use a free function without a path.
    bare: bool,
    /// Whether `super` or `crate` can stand for a module that has the function.
    near: bool,
}

impl<'a> Tree<'a> {
    fn new(sources: &'a [Source]) -> Self {
        let mut tree = Self {
            sources,
            aliases: BTreeMap::new(),
            declared: BTreeMap::new(),
        };
        for source in sources {
            for (new, old) in &source.aliases {
                tree.aliases.entry(old).or_default().push((new, source));
            }
            for (file, module) in &source.modules {
                let declared = tree.declared.entry(file).or_default();
                declared.push((&source.path, module));
            }
        }
        tree
    }

    fn declarations(&self, path: &str) -> &[(&'a str, &'a str)] {
        self.declared.get(path).map_or(&[], Vec::as_slice)
    }

    /// Whether a file is a module below `home` or, by its name, a part beside it.
    fn is_below(&self, path: &str, home: &str) -> bool {
        path.starts_with(module_path(home))
            || self.declarations(path).iter().any(|(parent, _)| {
                *parent == home || (*parent != path && self.is_below(parent, home))
            })
    }

    /// The name and all new names that a file gives it or can have from another one.
    fn names(&self, name: &str, from: &Source) -> Vec<String> {
        let mut names = vec![name.to_owned()];
        let mut at = 0;
        while at < names.len() {
            for (new, giver) in self.aliases.get(names[at].as_str()).into_iter().flatten() {
                let imported = || {
                    let mut imports = from.imports.iter().flatten();
                    imports.any(|word| word == new || word == "*")
                };
                let by_path = || {
                    let modules = file_names(&giver.path);
                    let mut paths = from.words.windows(4);
                    paths
                        .any(|path| path[3] == *new && path[2] == ":" && modules.contains(&path[0]))
                };
                if !names.iter().any(|name| name == new)
                    && (giver.path == from.path || imported() || by_path())
                {
                    names.push((*new).to_owned());
                }
            }
            at += 1;
        }
        names
    }

    /// The names under which other files call a file as a module.
    fn modules(&self, path: &str) -> BTreeSet<String> {
        let mut modules = file_names(path);
        let declared = self.declarations(path).iter();
        modules.extend(declared.map(|(_, name)| (*name).to_owned()));
        let mut at = 0;
        while at < modules.len() {
            for (new, _) in self.aliases.get(modules[at].as_str()).into_iter().flatten() {
                if !modules.iter().any(|name| name == new) {
                    modules.push((*new).to_owned());
                }
            }
            at += 1;
        }
        modules.into_iter().collect()
    }

    /// Whether the rules of visibility let a file name `function` of the file `home`. A file
    /// directly in the folder `tests` is a program of its own, which no other file can call.
    fn can_name(&self, path: &str, function: &Function, home: &str) -> bool {
        // Only the host calls the `main` of a program.
        if path == home || function.name == "main" {
            return path == home;
        }
        let program = home.strip_prefix(package(home)).unwrap_or(home);
        let program = program.starts_with("/tests/") && program.matches('/').count() == 2;
        let shared = package(path) == package(home)
            || self
                .declarations(home)
                .iter()
                .any(|(parent, _)| package(parent) == package(path));
        self.is_below(path, home) || (function.open && !program && shared)
    }

    /// Whether a file imports one of the names from one of the places, by itself or with
    /// everything. In a file with a function of that name, `super` leads to the own one.
    fn imports(&self, from: &Source, names: &[String], followed: &Followed<'_>) -> bool {
        let own = names.iter().any(|name| from.declares("fn", name));
        from.imports.iter().any(|import| {
            let says = |wanted: &str| import.iter().any(|word| word == wanted);
            (names.iter().any(|name| says(name)) || (says("*") && !own))
                && self.leads_to(from, import, followed, !own)
        })
    }

    /// Whether the words of an import name a place of the function as a module. `near` tells
    /// whether `super` and its like can stand for one.
    fn leads_to(
        &self,
        from: &Source,
        import: &[String],
        followed: &Followed<'_>,
        near: bool,
    ) -> bool {
        import.iter().any(|word| match word.as_str() {
            "super" | "crate" | "self" => near && self.is_near(&from.path, followed),
            word => followed.modules.contains(word),
        })
    }

    fn is_near(&self, path: &str, followed: &Followed<'_>) -> bool {
        let mut places = followed.places.iter();
        places.any(|place| *place == path || self.is_below(path, place))
    }

    fn follow(&self, function: &'a Function, home: &'a str) -> Followed<'a> {
        let mut followed = Followed {
            function,
            home,
            places: vec![home],
            modules: self.modules(home),
        };
        if function.owner.is_some() || function.name == SHARED {
            return followed;
        }
        // An import makes the importing file a further place, for the files that import there.
        loop {
            let further = self.sources.iter().find(|source| {
                !followed.places.contains(&source.path.as_str())
                    && self.can_name(&source.path, function, home)
                    && self.imports(source, &self.names(&function.name, source), &followed)
            });
            let Some(further) = further else {
                return followed;
            };
            followed.places.push(&further.path);
            followed.modules.extend(self.modules(&further.path));
        }
    }

    /// The followed function as a file can call it, if it can.
    fn target(&self, from: &Source, followed: &'a Followed<'a>) -> Option<Target<'a>> {
        let Followed { function, home, .. } = *followed;
        let shared = function.name == SHARED;
        if !shared && !self.can_name(&from.path, function, home) {
            return None;
        }
        let near = self.is_near(&from.path, followed);
        let (names, bare) = if let Some(owner) = &function.owner {
            let names = self.names(owner, from);
            let other =
                |name: &String| from.declares("struct", name) || from.declares("enum", name);
            let known = names.iter().any(|name| from.says(name) && !other(name));
            let module = || {
                let mut paths = from.words.windows(3);
                near || from
                    .imports
                    .iter()
                    .any(|import| self.leads_to(from, import, followed, true))
                    || paths.any(|path| {
                        path[1] == ":" && path[2] == ":" && followed.modules.contains(&path[0])
                    })
            };
            if from.path != home && !known && !module() {
                return None;
            }
            (names, false)
        } else {
            let names = self.names(&function.name, from);
            let bare = shared || followed.places.contains(&from.path.as_str());
            (names, bare)
        };
        Some(Target {
            followed,
            names,
            bare,
            near,
        })
    }
}

/// Whether `caller` leads to a followed function.
fn reaches(caller: &Function, target: &Target<'_>) -> bool {
    let Target {
        followed,
        names,
        bare,
        near,
    } = target;
    let function = followed.function;
    let words = &caller.words;
    if function.name == SHARED {
        return names.iter().any(|name| caller.says(name));
    }
    let word = |at: usize| words.get(at).map_or("", String::as_str);
    let before = |at: usize, back: usize| at.checked_sub(back).map_or("", word);
    let is_path = |at: usize| word(at) == ":" && word(at + 1) == ":";
    let is_call = |at: usize| word(at + 1) == "(" || is_path(at + 1);
    // The place of the type or the module before `::`.
    let qualifier = |at: usize| {
        let place = at.checked_sub(3)?;
        is_path(at - 2).then_some(place)
    };

    let Some(owner) = &function.owner else {
        let places: Vec<usize> = (0..words.len())
            .filter(|at| names.iter().any(|name| name == word(*at)))
            .collect();
        let rebound = !places.is_empty() && caller.rebinds(names);
        return places.into_iter().any(|at| match qualifier(at).map(word) {
            Some("self") => *bare,
            Some("super" | "crate") => *near,
            Some(module) => followed.modules.contains(module),
            None => {
                let value = !rebound && word(at + 1) != ":";
                *bare && !matches!(before(at, 1), "." | "fn" | "'") && (is_call(at) || value)
            }
        });
    };
    let is_type = |word: &str| names.iter().any(|name| name == word);
    let own = caller.owner.as_ref() == Some(owner);
    let named = function.of_trait
        && (0..words.len())
            .any(|at| is_type(word(at)) && !matches!(before(at, 1), "struct" | "enum"));
    named
        || (0..words.len())
            .filter(|at| word(*at) == function.plain())
            .any(|at| match qualifier(at) {
                Some(place) if word(place) == "Self" => own,
                Some(place) if word(place) == ">" => {
                    // `<Type>::name` or `Type::<…>::name`.
                    let mut depth = 0_usize;
                    let start = (0..=place).rev().find(|at| {
                        match word(*at) {
                            ">" => depth += 1,
                            "<" => depth -= 1,
                            _ => {}
                        }
                        depth == 0
                    });
                    let start = start.unwrap_or(0).saturating_sub(3);
                    words[start..place].iter().any(|word| is_type(word))
                }
                Some(place) => is_type(word(place)),
                None => (own || !function.of_trait) && before(at, 1) == "." && is_call(at),
            })
}

/// Whether a literal names `name` as a whole word.
fn quotes(literal: &str, name: &str) -> bool {
    literal.ends_with('"')
        && literal
            .split(|part: char| !part.is_alphanumeric() && part != '_')
            .any(|word| word == name)
}

/// Every way out of a function to a profile, as the row of [`CHECKED`] names it.
fn ways(
    source: &Source,
    function: &Function,
    targets: &[Target<'_>],
    marked: &[&str],
) -> Vec<String> {
    let mut found = BTreeSet::new();
    if function.says(SYSTEM_CALL) {
        found.insert(SYSTEM_CALL);
    }
    for starter in STARTERS {
        if function.words.iter().any(|word| word.contains(starter)) {
            found.insert(starter);
        }
    }
    for name in marked {
        if *name != function.name && function.words.iter().any(|word| quotes(word, name)) {
            found.insert(name);
        }
    }
    for target in targets {
        let Followed {
            function: known,
            home,
            ..
        } = target.followed;
        let itself = *home == source.path && known.name == function.name;
        if !itself && reaches(function, target) {
            found.insert(&known.name);
        }
    }
    found.into_iter().map(str::to_owned).collect()
}

/// What to do about a function that breaks the rule.
fn remedy(function: &Function) -> &str {
    if function.name == EXAMPLE {
        "write `no_run` behind its fence, or add it to CHECKED"
    } else if function.kind == Kind::Test {
        "set #[ignore = \"creates a container profile in the user's account\"]; only if its way \
         ends before the profile, add this way to CHECKED with the reason"
    } else {
        "add it to CARRIERS; only if its way ends before the profile, add this way to CHECKED \
         with the reason"
    }
}

/// Everything below `root` that breaks the rule, as sentences for the reader of a failure.
fn findings(root: &Path, carriers: &[Row], checked: &[Row]) -> Vec<String> {
    let sources = read_sources(root);
    let tree = Tree::new(&sources);
    let listed = |rows: &[Row], source: &Source, function: &Function| {
        rows.iter()
            .any(|row| row.file == source.path && row.function == function.name)
    };
    let is_marked = |function: &Function| function.kind == Kind::Marked;
    let followed: Vec<Followed<'_>> = sources
        .iter()
        .flat_map(|source| source.functions.iter().map(move |known| (source, known)))
        .filter(|(source, function)| is_marked(function) || listed(carriers, source, function))
        .map(|(source, function)| tree.follow(function, &source.path))
        .collect();
    let mut found = Vec::new();
    // The rows whose function and way the sources still have.
    let mut alive = BTreeSet::new();
    let rows: Vec<&Row> = carriers.iter().chain(checked).collect();
    for source in &sources {
        if source.says(SYSTEM_CALL) && !CREATORS.contains(&source.path.as_str()) {
            found.push(format!(
                "{}: names {SYSTEM_CALL}; call {SHARED} instead, or add the file to CREATORS on purpose",
                source.path
            ));
        }
        let targets: Vec<Target<'_>> = followed
            .iter()
            .filter_map(|followed| tree.target(source, followed))
            .collect();
        let marked: Vec<&str> = followed
            .iter()
            .filter(|known| {
                is_marked(known.function) && package(known.home) == package(&source.path)
            })
            .map(|known| known.function.name.as_str())
            .collect();
        for function in &source.functions {
            let ways = ways(source, function, &targets, &marked);
            for (place, row) in rows.iter().enumerate() {
                if row.file == source.path
                    && row.function == function.name
                    && row.way.map_or(!ways.is_empty(), |way| {
                        function.says(way) || ways.iter().any(|known| known == way)
                    })
                {
                    alive.insert(place);
                }
            }
            if listed(carriers, source, function) {
                if function.kind != Kind::Other {
                    found.push(format!(
                        "{}: {} is a test and no carrier; take it out of CARRIERS and mark it",
                        source.path, function.name
                    ));
                }
                continue;
            }
            let ways: Vec<String> = ways
                .into_iter()
                .filter(|way| {
                    !checked.iter().any(|row| {
                        row.file == source.path
                            && row.function == function.name
                            && row.way == Some(way.as_str())
                    })
                })
                .collect();
            if ways.is_empty() || is_marked(function) {
                continue;
            }
            found.push(format!(
                "{}: {} leads to {}; {}",
                source.path,
                function.name,
                ways.join(", "),
                remedy(function)
            ));
        }
    }
    for creator in CREATORS {
        if !sources
            .iter()
            .any(|source| source.path == creator && source.says(SYSTEM_CALL))
        {
            found.push(format!(
                "{creator}: no longer names {SYSTEM_CALL}; take it out of CREATORS"
            ));
        }
    }
    for (place, row) in rows.iter().enumerate() {
        if !alive.contains(&place) {
            found.push(format!(
                "{}: {} is gone or no longer has the way of its row; take out the row ({})",
                row.file, row.function, row.reason
            ));
        }
    }
    found
}

const HELPERS: &str = "packages/probe/src/helpers.rs";
const TESTS: &str = "packages/probe/src/tests.rs";

/// The lists of the probe tree.
const LISTED: &[Row] = &[
    carries(CONFINE, SHARED, "probe"),
    carries(COORDINATOR, "Container::create", "probe"),
    carries(HELPERS, "Fixture::start", "probe"),
    carries(HELPERS, "Real::admit", "probe"),
    carries(HELPERS, "prepared", "probe"),
];
const ENDING: &[Row] = &[
    ends(TESTS, "refused_before", "Real::admit", "probe"),
    ends(TESTS, "other_process", HELPER_WORD, "probe"),
];

/// Sources of the probe tree without a violation. `HELPER_WORD` stands for the word.
const HARMLESS: &[(&str, &str)] = &[
    (
        CONFINE,
        "pub fn ensure_profile() { unsafe { CreateAppContainerProfile() } }",
    ),
    (
        COORDINATOR,
        "impl Container { fn create() -> Self { CreateAppContainerProfile() } }",
    ),
    (
        HELPERS,
        "use confine::ensure_profile;
         pub struct Fixture;
         impl Fixture { pub fn start(&self) { ensure_profile(); } fn other(&self) {} }
         pub struct Real;
         impl Host for Real { fn admit(&self) { confine::ensure_profile(); } }
         pub fn prepared<T>() where T: Host { Fixture.start() }
         pub fn fixture() -> Fixture { Fixture }",
    ),
    (
        "packages/probe/src/stage.rs",
        "#[cfg(windows)] #[path = \"helpers.rs\"] pub(crate) mod helper_host;
         pub use helper_host::{fixture, prepared};",
    ),
    (
        TESTS,
        r#"use super::helpers::{self, Fixture, Real, prepared};
        //! ```
        //! nothing();
        //! ```
        #[test] #[ignore = "creates a container profile in the user's account"]
        fn marked() { confine::ensure_profile(); }
        #[ignore = "creates container profiles"] #[test]
        fn marked_behind_a_helper() { Fixture.start(); start(["--exact", "marked"]); }
        /// Calls ensure_profile().
        ///
        /// ```no_run
        /// ensure_profile();
        /// ```
        /// ~~~text
        /// ensure_profile();
        /// ~~~
        #[test] fn harmless() { /* ensure_profile() */ let text = "ensure_profile()"; }
        #[test] fn other_method() { Fixture.other(); start(); }
        #[test] fn other_value() { let (prepared, _) = read(); assert!(prepared); }
        #[test] fn other_module() { elsewhere::prepared(); }
        #[test] fn refused_before() { serve(&Real); }
        #[test] fn other_process() { start("HELPER_WORD"); }"#,
    ),
    (
        "packages/apart/src/lib.rs",
        "struct Fixture; #[test] fn own_fixture() { Fixture.start(); prepared(); }",
    ),
    (
        "packages/apart/target/generated.rs",
        "fn generated() { ensure_profile(); }",
    ),
];

/// Invented files that break the rule in every function, except those named `harmless`.
const VIOLATIONS: &[(&str, &str)] = &[
    (
        "packages/apart/tests/direct.rs",
        "#[test] #[ignore = \"a container profile\"] fn direct() { CreateAppContainerProfile(); }",
    ),
    // A child process that starts a marked test, and one by the word of the helper.
    (
        "packages/probe/src/children.rs",
        r#"#[test] fn marked_child() { start(["--exact", "tests::marked", "--include-ignored"]); }
        #[test] fn helper_child() { lane(&["HELPER_WORD", "--run-dir", run]); }
        const PROGRAM: &str = "HELPER_WORD";"#,
    ),
    (
        "packages/probe/src/examples.rs",
        "/// ```
        /// # use platform::confine;
        /// confine::ensure_profile(\"example\").unwrap();
        /// ```
        pub fn documented() {}
        /// Prose.
        ///
        ///     use probe::helpers::prepared;
        ///     prepared();
        pub fn indented() {}
        #[doc = include_str!(\"../README.md\")]
        pub fn included() {}",
    ),
    (
        "packages/probe/README.md",
        "```sh\nensure_profile\n```\n\n```rust,should_panic\nensure_profile();\n```\n",
    ),
    // The helpers under the name of another module, and through its imports.
    (
        "packages/probe/src/stage.rs",
        "#[path = \"helpers.rs\"] mod helper_host;
         pub use helper_host::{prepared, prepared as ready};
         mod probe {
             use super::*;
             #[test] fn by_import() { prepared(); }
             #[test] fn by_module() { super::helper_host::prepared(); }
             #[test] fn by_parent() { super::prepared(); }
         }",
    ),
    (
        "packages/probe/src/user.rs",
        "use super::{helpers::fixture, stage::*};
         #[test] fn by_new_name() { ready(); }
         #[test] fn by_value() { fixture().start(); }",
    ),
    (
        "packages/probe/src/violations.rs",
        r#"use super::helpers::{self, Fixture as Box, Real, prepared};
        use super::{helpers::{Other, self as h}};
        use confine::{self as shut, ensure_profile as make};
        type Stage = Fixture;
        #[test] fn unmarked() { confine::ensure_profile(); }
        #[test] #[ignore] fn without_reason() { shut::ensure_profile(); }
        #[test] #[ignore = "slow"] fn other_reason() { ensure_profile(); }
        #[ignore = "a container profile"] fn no_test() { ensure_profile(); }
        #[test] fn renamed() { assert!(make("run").is_ok()); }
        #[test] fn behind_a_method() { let fixture = Box; fixture.start(); }
        #[test] fn behind_a_function() { prepared::<Real>(); }
        #[test] fn behind_a_path() { helpers::prepared(); }
        #[test] fn renamed_module() { h::prepared(); }
        #[test] fn by_alias() { let s = make_one(); Stage::start(&s); }
        #[test] fn by_type() { let s = make_one(); <Fixture>::start(&s); }
        #[test] fn handed_on() { run(prepared); }
        #[test] fn first_argument() { run(prepared, 3); }
        #[test] fn pointer() { let go = prepared; go(); }
        #[test] fn table() { for case in [prepared] { case(); } }
        #[test] fn behind_a_trait() { serve(&mut Real); }
        mod inner { #[tokio::main] async fn nested() { ensure_profile(); } }
        static START: fn() = ensure_profile;"#,
    ),
    // Ways that the rows of these functions do not name.
    (
        TESTS,
        r#"use super::helpers::Real;
        #[test] #[ignore = "a container profile"] fn marked() { ensure_profile(); }
        #[test] fn refused_before() { serve(&Real); confine::ensure_profile(); }
        #[test] fn other_process() { start("HELPER_WORD"); ensure_profile(); }
        #[test] fn behind_a_marked_test() { marked(); }"#,
    ),
];

/// The findings of these files, in order.
const FOUND: &[&str] = &[
    "packages/apart/tests/direct.rs names",
    "packages/probe/src/children.rs marked_child",
    "packages/probe/src/children.rs helper_child",
    "packages/probe/src/children.rs (outside",
    "packages/probe/src/examples.rs (example)",
    "packages/probe/src/examples.rs (example)",
    "packages/probe/src/examples.rs (example)",
    "packages/probe/src/stage.rs by_import",
    "packages/probe/src/stage.rs by_module",
    "packages/probe/src/stage.rs by_parent",
    "packages/probe/src/tests.rs refused_before",
    "packages/probe/src/tests.rs other_process",
    "packages/probe/src/tests.rs behind_a_marked_test",
    "packages/probe/src/user.rs by_new_name",
    "packages/probe/src/user.rs by_value",
    "packages/probe/src/violations.rs unmarked",
    "packages/probe/src/violations.rs without_reason",
    "packages/probe/src/violations.rs other_reason",
    "packages/probe/src/violations.rs no_test",
    "packages/probe/src/violations.rs renamed",
    "packages/probe/src/violations.rs behind_a_method",
    "packages/probe/src/violations.rs behind_a_function",
    "packages/probe/src/violations.rs behind_a_path",
    "packages/probe/src/violations.rs renamed_module",
    "packages/probe/src/violations.rs by_alias",
    "packages/probe/src/violations.rs by_type",
    "packages/probe/src/violations.rs handed_on",
    "packages/probe/src/violations.rs first_argument",
    "packages/probe/src/violations.rs pointer",
    "packages/probe/src/violations.rs table",
    "packages/probe/src/violations.rs behind_a_trait",
    "packages/probe/src/violations.rs nested",
    "packages/probe/src/violations.rs (outside",
];

/// Every function that leads to the creation of a container profile is a test left out of
/// ordinary runs with a reason that names the profile, a listed carrier, or a listed caller
/// whose named way ends before the creation. The system call stands in its two files, and no
/// list has a dead row.
///
/// # Panics
///
/// Panics only when this checkout cannot be read or parsed, or with every place that
/// breaks the rule and what to do about it.
///
/// ´claim:platform:no-ordinary-test-creates-a-container-profile´
/// ´test:integration:no-ordinary-test-creates-a-container-profile´
#[test]
fn no_ordinary_test_creates_a_container_profile() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let found = findings(&root, CARRIERS, CHECKED);
    assert!(
        found.is_empty(),
        "\nA container profile is an entry in the account of the person who runs the tests, so a \
         test that creates one runs only with that person's consent. The lists CARRIERS, CHECKED \
         and CREATORS are in packages/build-sync/tests/container_profile_consent.rs.\n{}\n",
        found.join("\n")
    );
}

/// The measurement finds an unmarked test, one with another reason, one behind a carrier, a
/// marked test or the word of a program, one behind another name of a module, a type or a
/// function, an example that runs, a way that a row does not name, a third place of the
/// system call and dead rows; it passes over marked tests, listed ways, comments and string
/// literals.
///
/// # Panics
///
/// Panics only when the probe tree cannot be written, or when an invented violation is
/// missed or a harmless function is reported.
///
/// ´claim:platform:unmarked-profile-tests-are-found-in-a-probe-tree´
/// ´test:integration:unmarked-profile-tests-are-found-in-a-probe-tree´
#[test]
fn unmarked_profile_tests_are_found_in_a_probe_tree() {
    let probe = tempfile::tempdir_in(temporary_root::temporary_root()).expect("probe tree");
    let write = |path: &str, text: &str| {
        let path = probe.path().join(path);
        fs::create_dir_all(path.parent().expect("probe directory")).expect("probe directory");
        fs::write(path, text.replace("HELPER_WORD", HELPER_WORD)).expect("probe file");
    };
    // The place and the function of each finding, without the remedy.
    let found = |carriers, checked| {
        let found = findings(probe.path(), carriers, checked);
        let found = found.iter().map(|sentence| {
            let (file, rest) = sentence.split_once(": ").expect("file");
            let (function, rest) = rest.split_once(' ').expect("function");
            assert!(
                [
                    "set #[ignore",
                    "CARRIERS",
                    "CREATORS",
                    "CHECKED",
                    "take out"
                ]
                .iter()
                .any(|remedy| rest.contains(remedy)),
                "{sentence}"
            );
            // The path of an example ends with the name of the function.
            let file = file.trim_end_matches(EXAMPLE).trim_end();
            format!("{file} {function}")
        });
        found.collect::<Vec<_>>()
    };

    for (path, text) in HARMLESS {
        write(path, text);
    }
    assert_eq!(found(LISTED, ENDING), Vec::<String>::new());

    for (path, text) in VIOLATIONS {
        write(path, text);
    }
    assert_eq!(found(LISTED, ENDING), FOUND);

    for (path, _) in VIOLATIONS {
        fs::remove_file(probe.path().join(path)).expect("probe file");
    }
    // A listed function that is gone, one that leads nowhere, a word that is gone, and a
    // test among the carriers.
    write(
        COORDINATOR,
        "impl Container { fn create() -> Self { Self } }",
    );
    write(
        TESTS,
        "#[test] fn refused_before() {}
         #[test] fn other_process() { start(); }
         #[test] fn listed() { ensure_profile(); }",
    );
    let carriers = [
        carries(CONFINE, SHARED, "probe"),
        carries(COORDINATOR, "Container::create", "probe"),
        carries(HELPERS, "Fixture::start", "probe"),
        carries(HELPERS, "Real::admit", "probe"),
        carries(HELPERS, "prepared", "probe"),
        carries(HELPERS, "gone", "probe"),
        carries(TESTS, "listed", "probe"),
    ];
    let expected = [
        format!("{TESTS} listed"),
        format!("{COORDINATOR} no"),
        format!("{COORDINATOR} Container::create"),
        format!("{HELPERS} gone"),
        format!("{TESTS} refused_before"),
        format!("{TESTS} other_process"),
    ];
    assert_eq!(found(&carriers, ENDING), expected);
}
