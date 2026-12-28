//! Names and constants that modules of both platforms share.

/// Complete SHA-256 of the program behind the loop's reviewed credential structure record.
///
/// An executable supplier cannot select the independent record; bind all program bytes
/// before authority access (´proto:superlooplane:claude-owner-program-binding´).
pub const CLAUDE_SCHEMA_PROGRAM_SHA256: &str =
    "708c77b204db30086ff6f1ed34577bda03e1be74ced80557cbf7b54249ebf0bd";

/// The owner-side refresh host is recorded separately from the worker proxy list.
pub const REFRESH_HOST: &str = "auth.openai.com";

/// Grammar of the `requests` command family.
pub const REQUESTS_USAGE: &str = "publish-snapshot LOOP|provision-registry LOOP [--state-root DIR] [--dry-run]|rewrite LOOP {--dry-run|--expect-digest HEX}|rebuild-index LOOP|status LOOP [--pending]|list LOOP [--pending] [--state waiting|observed|marked|adjudicated]|wait LOOP [--state waiting|observed|marked|adjudicated] [--run RUN] [--timeout SECONDS (default 60, maximum 600; 200 ms minimum pause, twice shared-hold wall after slow reads; timeout exits 1 and names lock contention if unread; other record refusals exit 2)]|triage LOOP [RUN (compatibility array)] (stdin cap 65,536 bytes; about 100 typical 600-byte label lines)|review LOOP REQUEST_ID|adjudicate LOOP (JSON on stdin)|modes LOOP|set-mode LOOP {loop MODE|class CLASS MODE} SETTER EVIDENCE [REQUEST_ID ...]|correct-mode LOOP CLASS REQUEST_ID SETTER";

/// Exact environment names supplied by the two supported clients. No worker environment
/// and no image input may name one of them.
pub(crate) const VENDOR_CREDENTIAL_VARIABLES: [&str; 6] = [
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "OPENAI_API_KEY",
    "OPENAI_AUTH_TOKEN",
    "CODEX_API_KEY",
];

/// Arguments by which a boxed or confined Claude worker prints its event stream. The
/// outer confinement takes the place of the permission questions.
pub(crate) const CLAUDE_PRINT_ARGUMENTS: [&str; 7] = [
    "-p",
    "--output-format",
    "stream-json",
    "--verbose",
    "--permission-mode",
    "bypassPermissions",
    "--dangerously-skip-permissions",
];

/// Comment that opens the generated SSH configuration of a loop's Codex lanes.
pub(crate) fn route_header(name: &str, nodes: &[&str]) -> String {
    format!(
        "# Worker-server access for the {} superloop's Codex lanes.\n# Selected estate nodes; the brief scopes which alias a lane may use. Values\n# selected from the instance routes registry ({});\n# registry of record: ~/.local/share/orchestration-instance/servers.md. The key is the loop's own worker\n# key, opening only the loop's own confined account.\n",
        name,
        nodes.join(",")
    )
}
