# `staff-provision` · `guide:staffprovision:staff-provision`

The `staff-provision` package supplies the private `account` helper behind `superloop account`. It keeps key custody separate from privileged server changes: a superloop mints its own private keys locally with `superloop account keygen`, while the orchestrator alone runs `superloop account` through an owner SSH alias. The helper never transmits private key material.

The package uses the standard library and, on Windows, the shared platform layer for access rules, held directories and process starts. Pure planners turn probed state into ordered exact-argv command plans, and an injected `Runner` owns every external command. Unit tests use a scripted runner; they never contact a server or invoke a real `ssh-keygen`.

## Key generation · `sec:staffprovision:loop-keygen`

```text
Usage: superloop account keygen --loop NAME [--dir KEYDIR]

Mint a loop master key and an independently revocable Codex worker key.

Options:
  --loop NAME    Loop and requested account name (required)
  --dir KEYDIR   Key directory (default: $HOME/.ssh)
  -h, --help     Show this help
```

The loop name follows the bootstrap account-name grammar and cannot be a reserved administrative identity. Before key generation, the tool probes all four destinations and refuses on the first existing file or symbolic link. There is no force mode.

The exact generated paths and comments are:

```text
KEYDIR/NAME_ed25519        NAME@workstation
KEYDIR/NAME_ed25519.pub
KEYDIR/NAME-codex_ed25519  NAME-codex@workstation
KEYDIR/NAME-codex_ed25519.pub
```

Generation uses `ssh-keygen -t ed25519 -N ""` through the runner. Before probing or generating any key, `superloop account keygen` requires all four variables below; none has a default.

|Variable|Value|
|--------|-----|
|`LOOP_KEYGEN_COORDINATOR`|A non-empty, single-line request-recipient label. The example value is `Example Coordinator`.|
|`LOOP_KEYGEN_CLIENT_CONFIG`|The non-empty, single-line path to the operator's client SSH configuration. The example value is `/home/example/.ssh/config`.|
|`LOOP_KEYGEN_SSH_RECORDS`|Zero or more newline-separated records. Every non-empty record has exactly `alias`, `user`, and `identity_file` fields separated by literal tabs; the variable itself is still required when its value is empty.|
|`LOOP_KEYGEN_ROUTES`|Zero or more newline-separated routes copied from the registered node endpoints. Each line contains tab-separated `alias`, `address`, `port`, and an optional public host key (`algorithm base64 [comment]`); an omitted or empty fourth field means unpinned. The variable is required even when empty.|

For example, a two-record `LOOP_KEYGEN_SSH_RECORDS` value is:

```text
sagofink-orchestration	example-loop	/keys/example-loop-codex_ed25519
mondreiher-analysis	example-loop	/keys/example-loop-codex_ed25519
```

The configured coordinator labels the request banner and its `To:` field; the provisioning request text is unchanged. Each SSH record must have exactly one route in `LOOP_KEYGEN_ROUTES`, and each route must name a record's alias; duplicate records and missing, duplicate or unmatched routes refuse with the alias named before any key is generated. Route addresses must be valid IP addresses or DNS hostnames, ports must be canonical decimal values from 1 to 65535, and supplied public host keys must have two or three fields with a known SSH algorithm and decodable base64. New loops cannot resolve arbitrary aliases through the loop-specific instance registry before registration, so the caller supplies these explicit routes from the registered node's endpoint and public host key.

The rendered SSH configuration begins with `Include CLIENT_CONFIG`, then each stanza renders `Host` from the record's alias, `HostName` and `Port` from its route, `User` and `IdentityFile` from the record, and `IdentitiesOnly yes`. A pinned route adds `UserKnownHostsFile` naming `known_hosts.routes` beside `CLIENT_CONFIG` and `StrictHostKeyChecking yes`; the runner creates that mode-0600 file with `address algorithm key` lines for port 22 and `[address]:port algorithm key` lines for other ports, refusing an existing destination before generating keys. If key generation fails after that write, the companion remains and must be inspected and removed before retrying. The client configuration's parent directory must already exist, and the client configuration must not itself be named `known_hosts.routes`. A route without a key uses `StrictHostKeyChecking accept-new` and prints a comment naming the alias as unpinned. The generated stanza is printed for the caller to install; the tool writes only the pinned companion and key files, and never edits the included client configuration.

A missing variable reports `NAME is required`, a non-UTF-8 variable reports `NAME must be UTF-8`, and either case is a `usage_error` with status 2. A malformed record, including one with a missing, empty, or extra field, reports `LOOP_KEYGEN_SSH_RECORDS line N must contain exactly alias, user, and identity_file separated by tabs` as a `usage_error` with status 2. An `alias` or `user` that is an IP address, a socket address, contains a colon, starts with a hyphen, or contains bytes outside ASCII letters, digits, hyphen, underscore, and dot is refused as `alias_only_addressing` with status 3 before any key command runs.

After generation, output contains both public keys verbatim, the ready-to-send request for the configured coordinator, and the configured SSH records with explicit routes using the Codex worker identity. The private keys remain in `KEYDIR`.

## Account changes · `sec:staffprovision:staff-provision`

```text
Usage:
  superloop account check --server BIRD [--ssh-alias ALIAS] ACCOUNT
  superloop account create --server BIRD [--ssh-alias ALIAS] ACCOUNT --class loop|human --uid UID --key PUBKEY_FILE [--key PUBKEY_FILE]... [--showcase ACCOUNT] [--dry-run]
  superloop account admit-key --server BIRD [--ssh-alias ALIAS] ACCOUNT [--mirror-showcase ACCOUNT] [--key PUBKEY_FILE]... [--dry-run]

Options:
  --server BIRD              Server name; default alias is BIRD-owner
  --ssh-alias ALIAS          Override the owner SSH alias
  --class loop|human         Registry class for create
  --uid UID                  New decimal UID, greater than 1000
  --key PUBKEY_FILE          Public-key input; repeat for multiple files
  --showcase ACCOUNT         Required mirror target for class loop
  --mirror-showcase ACCOUNT  Mirror admitted loop keys to this account
  --dry-run                  Probe and print exact argv without mutations
  -h, --help                 Show this help

admit-key reads public-key lines from standard input when --key is absent.
```

Every remote command uses `ssh` with the pinned host-key file named by `SUPERLOOP_ACCOUNT_KNOWN_HOSTS`, strict host-key checking and the selected alias. Privileged commands continue with `sudo -n`; a nonzero noninteractive-sudo result is a refusal and is never retried. Every command report includes its exact local argv and measured monotonic wall duration. A dry run performs current-state read probes, prints mutation and conditional post-create probe argv plus stdin payloads, and executes no mutation.

### Owner guard · `sec:staffprovision:owner-guard`

Before an existing account can be changed, read-only probes in the same invocation must establish all three conditions:

- its explicit `SELinux` login mapping is exactly `staff_u`;
- its group list does not contain `wheel`; and
- its UID is greater than 1000.

Managed accounts must also use `/var/home/ACCOUNT`, and managed SSH paths cannot be symbolic links or unexpected file kinds. A showcase account receives its own complete guard before any mirror write.

Creation uses the inverse pre-state guard: the account must not exist and the requested UID must be free. The first ordered mutations are `useradd`, the explicit `staff_u` mapping, and password lock. The new account is then re-probed and must pass the ordinary guard before `.ssh`, keys, correspondence, or loop hubs are installed. A failed post-create guard is a critical divergence.

### Subcommands · `sec:staffprovision:subcommands`

`check` is read-only and exits successfully with an existence verdict. For an existing account it reports UID, groups with `wheel` visibly marked as administrative, explicit `SELinux` mapping, home path, `.ssh/`, `authorized_keys`, `git/`, `loops/`, `correspondence/`, and a local `ssh-keygen -lf /dev/stdin` result for every installed noncomment key line.

`create` mirrors the bootstrap account sequence. It creates a private-group Bash account at the requested UID and `/var/home/ACCOUNT`, maps it to `staff_u`, locks its password, installs `.ssh/` at 0700 and `authorized_keys` at 0600, creates `correspondence/` at 0755, and restores `SELinux` file contexts. A loop class additionally creates `git/` and `loops/` at 0755 and requires an explicit guarded showcase account whose installed keys receive the loop keys with exact-line deduplication.

`admit-key` accepts repeated files or standard input. Every input line must contain an OpenSSH type token followed by decodable base64; leading whitespace, trailing whitespace, blank lines, comments, and malformed payloads are refused with the source and one-based line number. Exact installed-line duplicates are skipped. The report identifies every added and skipped source line separately for the target and optional showcase. SSH ownership and modes are converged even when every key is already present. Supplying `--mirror-showcase` declares loop semantics for the emitted registry class; without it, the emitted class is `human`.

After a successful non-dry-run create or admission, the tool re-probes and reports the target, then prints a bootstrap registry block containing:

```text
accounts/ACCOUNT/uid:
UID
accounts/ACCOUNT/class:
CLASS
accounts/ACCOUNT/authorized_keys:
PUBLIC_KEY_LINES
```

The block is intended for the external key-custody registry. Showcase registry key content remains empty; mirrored aggregate keys are installed state, not showcase-owned registry input.

## Exit codes and diagnostics · `sec:staffprovision:exit-codes-and-diagnostics`

Exit status 0 means help or successful completion. Status 1 is a runtime, critical-divergence, or publication failure. Status 2 is invalid usage or a command the host does not support. Status 3 is a classed input or safety refusal.

Every nonzero path writes ``PROGRAM: CLASS: DETAIL`` to standard error. The complete class list is:

|Class|Condition|
|-----|---------|
|`usage_error`|The command line, name, UID, or environment is invalid.|
|`alias_only_addressing`|A key-generation SSH record alias or user is endpoint-shaped or is not a valid alias token.|
|`path_exists`|A key-generation destination already exists.|
|`public_key_missing`|No public-key lines were supplied.|
|`public_key_malformed`|An input line is not a type token plus decodable base64.|
|`input_failure`|A named key file or standard input cannot be read.|
|`command_failure`|A local command or SSH process cannot be executed.|
|`ssh_failure`|An unprivileged SSH command exits unsuccessfully.|
|`sudo_refused`|A remote `sudo -n` command exits unsuccessfully.|
|`remote_probe_failure`|A read-only remote probe returns invalid state.|
|`account_missing`|An `admit-key` target does not exist.|
|`account_exists`|A `create` target already exists.|
|`uid_taken`|A `create` UID is already assigned.|
|`showcase_required`|A loop-class create omitted its explicit showcase account.|
|`guard_mapping`|A mutation target is not explicitly mapped to `staff_u`.|
|`guard_wheel`|A mutation target belongs to `wheel`.|
|`guard_uid`|A mutation target UID is not greater than 1000.|
|`unsafe_path`|A managed home or SSH path is nonstandard or has an unsafe file kind.|
|`critical_divergence`|A changed account fails post-change verification.|
|`host-unsupported`|The host cannot establish a property the command requires.|
|`publication_failure`|The tool cannot publish its report or diagnostic.|

## Windows hosts · `sec:staffprovision:windows-hosts`

On Windows the tool starts only the OpenSSH programs that Windows installs, `OpenSSH\ssh.exe` and `OpenSSH\ssh-keygen.exe` below the system directory, each directly with its exact arguments. The host itself names that directory, which must have a drive letter; `SystemRoot` and `PATH` have no part in it. A `PATH` search can find another OpenSSH build whose command-line splitting may remove the quoting of a remote command, so no program is started by bare name. A missing program refuses with `host-unsupported: account requires the bundled OpenSSH programs at their system directory path` and status 2; `keygen` names itself in the same message. Each program runs in a unit that ends with the program or with the tool, whichever is first, together with everything the program started; output of such a descendant counts up to that moment. A run has no time limit, as on Unix. A program that ends while its input pipe still refuses part of the input is a `command_failure`, even with status 0. A smaller input that fits into the pipe and stays unread goes unnoticed, as on Unix; that covers the `y` for `ssh-keygen` and a single public key. An output that a process outside the unit keeps open is a `command_failure` too, never an endless wait.

The planned remote commands are identical on every host; the local parts differ as follows. The Windows spellings of the fingerprint input, the null device and the option paths follow the OpenSSH manual and Windows naming; they are not measured against the bundled programs.

|Property|Unix|Windows|
|--------|----|-------|
|Default key directory|`$HOME/.ssh`|`.ssh` in the user profile directory; `HOME` is not read|
|Fingerprint input|`ssh-keygen -lf /dev/stdin`|`ssh-keygen -lf -`|
|Empty global host-key list|`/dev/null`|`NUL`|
|Paths in OpenSSH options and stanzas|verbatim|forward slashes; quoted when they contain a space or an apostrophe; `%` doubled|
|Occupied key destination|`test -e` and `test -L`|a lookup that does not follow links|
|Private keys and `known_hosts.routes`|mode 0600|a protected access rule for the calling user alone, present from creation|
|Links in the key or client configuration path|followed|refused as `unsafe_path`|

`keygen` creates each private key file empty, exclusively and under the owner-only rule in `KEYDIR`, then lets `ssh-keygen` overwrite it by answering its question with `y`. Afterwards the tool requires the same file, with content and with exactly that rule. A replaced file or a changed rule is a `command_failure`; the files remain and must be inspected and removed, because they can hold a key. When `ssh-keygen` fails without writing, or the host stores another rule at creation, the empty file is removed. The public key files carry the access that `ssh-keygen` gives them. How the bundled `ssh-keygen` answers a piped confirmation and treats the rule of an existing file is unmeasured; a deviation ends in one of these refusals.

`KEYDIR` and the directory of `CLIENT_CONFIG` must lie on a local NTFS drive, or `keygen` refuses as `host-unsupported` with status 2. A missing `.ssh` in the profile directory is created for the calling user alone, and that rule passes to files created in it later; any other missing directory is an error. The presence of `ssh-keygen`, the directory of a routes file to be written and `KEYDIR` are checked, in this order, before anything is created. `KEYDIR` stays held until the public keys are read from it, and a public key that is a link or a directory is refused as `unsafe_path`.

OpenSSH expands `${` in option paths and has no escape for it, so a path with `${` in `SUPERLOOP_ACCOUNT_KNOWN_HOSTS`, `CLIENT_CONFIG` or an identity file refuses as `host-unsupported` with status 2 before anything is written or started. `CLIENT_CONFIG` is also refused when it contains `[`, which `Include` reads as a pattern, or `%`, which only some OpenSSH releases expand there.

## Public account dispatch · `sec:staffprovision:public-account-dispatch`

The package installs one private `account` binary. Public callers use `superloop account keygen|check|create|admit-key`; the root delegates through its configured absolute helper path and preserves exact arguments, streams and status. For account operations, put the verb before `--server BIRD [--ssh-alias ALIAS] ACCOUNT`.

Every remote account operation requires `SUPERLOOP_ACCOUNT_KNOWN_HOSTS` to name an existing absolute regular host-key file. SSH uses strict checking against that file, disables global host-key lookup and updates, and disables connection sharing and local-command hooks. A first-contact check cannot establish trust by writing a new host key; unknown keys refuse. Deploy the reviewed pinned host-key file before switching account callers.
