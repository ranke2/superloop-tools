pkg_run_worker_rust = files(
  'src/alloc.rs',
  'src/app.rs',
  'src/bin/worker-run.rs',
  'src/cli.rs',
  'src/clock.rs',
  'src/entry.rs',
  'src/error.rs',
  'src/layout.rs',
  'src/lib.rs',
  'src/table.rs',
  'src/tests/mod.rs',
  'src/watch.rs',
  'src/windows.rs',
  'src/windows/app.rs',
  'src/windows/app_tests.rs',
  'src/windows/layout.rs',
  'src/windows/plan.rs',
  'src/windows/store.rs',
  'tests/settings_contract.rs',
  'tests/mail_anchors.rs',
  'tests/windows_refusal.rs',
  'tests/windows_worker.rs',
)

pkg_run_worker_prose = files(
  'README.md',
)

pkg_run_worker_toml = []

pkg_run_worker_install = []

pkg_run_worker_excluded_rust = []

pkg_run_worker_excluded_prose = []

pkg_run_worker_excluded_toml = []

pkg_run_worker_sync_outputs = []

pkg_run_worker_sync_run_worker = custom_target(
  'sync-worker-run',
  output: ['worker-run', 'worker-run.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-worker-run', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'run-worker', 'worker-run', '@OUTPUT0@'],
  build_by_default: true,
  install: true,
  install_dir: [get_option('libexecdir') / 'superloop', get_option('datadir') / 'superloop' / 'build-records'],
)
pkg_run_worker_sync_outputs += pkg_run_worker_sync_run_worker

# Machine-readable Meson ledger rows; build-sync checks their measured identities.





dependency_ledger += ['''
{"kind":"package","name":"run-worker","manifest":"packages/run-worker/Cargo.toml","tier":3,"release_group":"run-worker","version_authority":"packages/run-worker/Cargo.toml"}
{"kind":"program","identity":"libexec/worker-run","output":"packages/run-worker/worker-run","package":"run-worker","version_authority":"packages/run-worker/Cargo.toml","form":"rust","installation_class":"libexec","cargo_binary":"worker-run","callers":["release-suite","run-worker","superloop-lane"]}
{"kind":"call","site":"packages/run-worker/src/tests/mod.rs:\"/bin/sh\"#1","caller":"run-worker","owner":"RUNWORKER","selector":"\"/bin/sh\"","callee":"external:/bin/sh","lookup":"configured-external","contract":"POSIX shell command execution with the supplied arguments, streams and exit status"}
{"kind":"meson-call","site":"packages/run-worker/meson.build:custom_target#1","sha256":"aae81b7f83a3be4002c71886f36a1ac71c8a6557bec7083f02b90f8abd0df1bf","caller":"meson:run-worker","owner":"run-worker","callees":["external:env","libexec/build-sync"],"lookup":"build-artifact","contract":"Stage the declared binary from the shared workspace artifact without compilation; validate its installed identity and publish changed bytes with the owning version, release group, repository and full source commit","scope_sha256":"c96440e3b825a4fc0ab6d04254add6edadcfeb9a0a0d15c1e78168c551b04ae4"}
{"kind":"meson-call","site":"packages/run-worker/meson.build:find_program#1","sha256":"b62d20523b3020eda924514b28e44088ad53c63f5119c0cbe311ef37a405f3ac","caller":"meson:run-worker","owner":"run-worker","callees":["external:env"],"lookup":"public-command","contract":"Resolve the required env executable during configuration and refuse if unavailable","scope_sha256":"c96440e3b825a4fc0ab6d04254add6edadcfeb9a0a0d15c1e78168c551b04ae4"}
{"kind":"installation","route":"native","source":"build:packages/run-worker/worker-run","destination":"@libexecdir@/superloop/worker-run","owner":"run-worker"}
{"kind":"installation","route":"native","source":"build:packages/run-worker/worker-run.build.json","destination":"@datadir@/superloop/build-records/worker-run.build.json","owner":"run-worker"}
{"kind":"call","site":"packages/run-worker/tests/settings_contract.rs:& binary#1","caller":"run-worker","owner":"RUNWORKER","selector":"& binary","callee":"libexec/worker-run","lookup":"test-executable","binding":"CARGO_BIN_EXE_worker-run","contract":"Run the resolved built binary from a protected fixture path and assert the retired-setting replacement from production output"}
{"kind":"call","site":"packages/run-worker/tests/windows_refusal.rs:env ! (\"CARGO_BIN_EXE_worker-run\")#1","caller":"run-worker","owner":"RUNWORKER","selector":"env ! (\"CARGO_BIN_EXE_worker-run\")","callee":"libexec/worker-run","lookup":"test-executable","binding":"CARGO_BIN_EXE_worker-run","contract":"Run each command in an empty profile and assert the named Windows refusal, its streams and status, and the absence of any new file"}
{"kind":"call","site":"packages/run-worker/tests/windows_worker.rs:std :: env :: current_exe () . expect (\"test program\")#1","caller":"run-worker","owner":"RUNWORKER","selector":"std :: env :: current_exe () . expect (\"test program\")","callee":"fixture:run-worker:self","lookup":"test-executable","binding":"current_exe","contract":"Reexecute the same test binary with exact fixture selection as the descendant that a confined worker leaves to its unit"}
{"kind":"external-program","identity":"fixture:run-worker:self","selector":"current_exe","contract":"Reexecute the same test binary with exact fixture selection as the descendant of a confined worker","callers":["run-worker"]}
{"kind":"call","site":"packages/run-worker/src/windows/store.rs:\"cmd\"#1","caller":"run-worker","owner":"RUNWORKER","selector":"\"cmd\"","callee":"external:cmd","lookup":"public-command","contract":"Create a directory junction fixture on Windows"}
{"kind":"call","site":"packages/run-worker/src/windows/store.rs:program#1","caller":"run-worker","owner":"RUNWORKER","selector":"program","callee":"external:icacls.exe","lookup":"test-executable","contract":"Give a fixture file the rule of one group that the test process holds, which stands in for the mark of a loop"}
{"kind":"delegated-call","identity":"run-worker-windows-entry","caller":"run-worker","callee":"external:superloop-entry","selector":"RUN_WORKER_ENTRY_BIN","lookup":"configured-external","execution_host":"Windows owner host","path":"packages/run-worker/src/windows/app.rs","anchor":".run(&command(\"enter\", argv, IoMode::Inherit)?)","contract":"Run this program again inside its loop through the configured entry program in the service strength, which is not offered, with inherited output streams, and carry its exit status"}
{"kind":"delegated-call","identity":"run-worker-windows-area","caller":"run-worker","callee":"external:superloop-entry","selector":"RUN_WORKER_ENTRY_BIN","lookup":"configured-external","execution_host":"Windows owner host","path":"packages/run-worker/src/windows/app.rs","anchor":".run(&command(\"area-path\", argv, IoMode::Capture)?)","contract":"Read the loop's area in the service strength from the configured entry program and require the loop home to be that folder"}
{"kind":"delegated-call","identity":"run-worker-windows-git","caller":"run-worker","callee":"external:git","selector":"RUN_WORKER_GIT_BIN","lookup":"configured-external","execution_host":"Windows owner host","path":"packages/run-worker/src/windows/app.rs","anchor":"run_one(host, &request(label, words, IoMode::Inherit)?)?;","contract":"Clone the hub into the worker's clone, detach it at the commit, set its author and remove its remote with the configured absolute git program"}
{"kind":"test-tool","consumer":"run-worker","binding":"CARGO_BIN_EXE_worker-run","provider":"cargo-target","callee":"libexec/worker-run","suite":"cargo-test","contract":"Cargo supplies worker-run for the private reader refusal fixture"}
''']

dependency_ledger += ['''
{"kind":"call","site":"packages/run-worker/tests/mail_anchors.rs:\"/usr/bin/podman\"#1","caller":"run-worker","owner":"RUNWORKER","selector":"\"/usr/bin/podman\"","callee":"external:/usr/bin/podman","lookup":"configured-external","contract":"Create and inspect fictional worker storage under the real rootless map"}
{"kind":"call","site":"packages/run-worker/tests/mail_anchors.rs:\"/usr/bin/podman\"#2","caller":"run-worker","owner":"RUNWORKER","selector":"\"/usr/bin/podman\"","callee":"external:/usr/bin/podman","lookup":"configured-external","contract":"Remove only the isolated worker fixture after the namespace acceptance"}
{"kind":"call","site":"packages/run-worker/tests/mail_anchors.rs:binary ()#1","caller":"run-worker","owner":"RUNWORKER","selector":"binary ()","callee":"libexec/worker-run","lookup":"test-executable","binding":"CARGO_BIN_EXE_worker-run","contract":"Require a named missing-manifest refusal from the real private entry"}
''']
