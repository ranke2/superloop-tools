# Tier 2; package.version is the version authority; release group superloop-entry.
pkg_superloop_entry_rust = files(
  'build.rs',
  'src/area.rs',
  'src/command_line.rs',
  'src/configuration.rs',
  'src/entry_mark.rs',
  'src/exposure.rs',
  'src/invocation.rs',
  'src/lib.rs',
  'src/main.rs',
  'src/measure_main.rs',
  'src/measurement.rs',
  'src/refusal.rs',
  'src/strength.rs',
  'src/token_facts.rs',
  'src/windows/accounts.rs',
  'src/windows/area.rs',
  'src/windows/client.rs',
  'src/windows/directory.rs',
  'src/windows/dispatch.rs',
  'src/windows/exposure.rs',
  'src/windows/handle.rs',
  'src/windows/held.rs',
  'src/windows/job.rs',
  'src/windows/lock.rs',
  'src/windows/logon.rs',
  'src/windows/measure/caller.rs',
  'src/windows/measure/coordinator.rs',
  'src/windows/measure/host.rs',
  'src/windows/measure/mod.rs',
  'src/windows/measure/probe.rs',
  'src/windows/measure/service.rs',
  'src/windows/measure/task.rs',
  'src/windows/mod.rs',
  'src/windows/pipe.rs',
  'src/windows/program.rs',
  'src/windows/security.rs',
  'src/windows/service.rs',
  'src/windows/setup.rs',
  'src/windows/sid.rs',
  'src/windows/stage.rs',
  'src/windows/start.rs',
  'src/windows/status.rs',
  'src/windows/token.rs',
  'src/windows/tree.rs',
  'src/windows/wide.rs',
  'src/wire.rs',
  'tests/contained_caller.rs',
  'tests/library_search.rs',
)
pkg_superloop_entry_prose = files('README.md')
pkg_superloop_entry_toml = []
pkg_superloop_entry_install = []
pkg_superloop_entry_excluded_rust = []
pkg_superloop_entry_excluded_prose = []
pkg_superloop_entry_excluded_toml = []
pkg_superloop_entry_sync_outputs = []

# Built and versioned, deliberately never installed: the lock strength runs from a copy beside superloop.
pkg_superloop_entry_sync_entry = custom_target(
  'sync-superloop-entry',
  output: ['superloop-entry', 'superloop-entry.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-entry', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-entry', 'superloop-entry', '@OUTPUT0@'],
  build_by_default: true,
)
pkg_superloop_entry_sync_outputs += pkg_superloop_entry_sync_entry
pkg_superloop_entry_sync_entry_measure = custom_target(
  'sync-superloop-entry-measure',
  output: ['superloop-entry-measure', 'superloop-entry-measure.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-entry-measure', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-entry', 'superloop-entry-measure', '@OUTPUT0@'],
  build_by_default: true,
)
pkg_superloop_entry_sync_outputs += pkg_superloop_entry_sync_entry_measure

# Machine-readable Meson ledger rows.
dependency_ledger += ['''
{"kind":"package","name":"superloop-entry","manifest":"packages/superloop-entry/Cargo.toml","tier":2,"release_group":"superloop-entry","version_authority":"packages/superloop-entry/Cargo.toml"}
''']

dependency_ledger += ['''
{"kind":"program","identity":"build/superloop-entry","output":"packages/superloop-entry/superloop-entry","package":"superloop-entry","version_authority":"packages/superloop-entry/Cargo.toml","form":"rust","installation_class":"build","cargo_binary":"superloop-entry","callers":["release-suite","superloop-entry"]}
{"kind":"program","identity":"build/superloop-entry-measure","output":"packages/superloop-entry/superloop-entry-measure","package":"superloop-entry","version_authority":"packages/superloop-entry/Cargo.toml","form":"rust","installation_class":"build","cargo_binary":"superloop-entry-measure","callers":["release-suite","superloop-entry"]}
{"kind":"external-program","identity":"fixture:superloop-entry:system-tools","selector":"system_program(program)","contract":"Tools of the Windows system folder, icacls.exe and cmd.exe, that a fixture names by their full paths","callers":["superloop-entry"]}
{"kind":"external-program","identity":"fixture:superloop-entry:packaged-program","selector":"app execution alias target","contract":"Installed program of an app package that a test starts suspended and ends unrun","callers":["superloop-entry"]}
{"kind":"external-program","identity":"external:superloop-entry:tools","selector":"git, ssh, ssh-keygen","contract":"Programs from the search path of the entered process; the probe records whether each starts and succeeds","callers":["superloop-entry"]}
{"kind":"external-program","identity":"external:superloop-entry:entered-program","selector":"enter argument","contract":"Program named by the caller of an entry; its arguments, environment, streams and exit value pass through","callers":["superloop-entry"]}
{"kind":"call","site":"packages/superloop-entry/src/windows/lock.rs:system_program (program)#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"system_program (program)","callee":"fixture:superloop-entry:system-tools","lookup":"test-executable","contract":"Set access rules and create a junction in an area fixture"}
{"kind":"call","site":"packages/superloop-entry/src/windows/lock.rs:system_program (\"icacls.exe\")#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"system_program (\"icacls.exe\")","callee":"external:icacls","lookup":"configured-external","contract":"Close a fixture file that has an outer name to everyone but the system"}
{"kind":"call","site":"packages/superloop-entry/src/windows/tree.rs:\"cmd.exe\"#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"\"cmd.exe\"","callee":"external:cmd.exe","lookup":"public-command","contract":"Create a directory junction fixture on Windows"}
{"kind":"call","site":"packages/superloop-entry/src/windows/service.rs:\"cmd.exe\"#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"\"cmd.exe\"","callee":"external:cmd.exe","lookup":"public-command","contract":"Start a process that ends at once and stands for a signalled stop"}
{"kind":"call","site":"packages/superloop-entry/src/windows/service.rs:\"cmd.exe\"#2","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"\"cmd.exe\"","callee":"external:cmd.exe","lookup":"public-command","contract":"Start a process whose end a bounded wait must name"}
{"kind":"call","site":"packages/superloop-entry/src/windows/program.rs:& target#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"& target","callee":"fixture:superloop-entry:packaged-program","lookup":"test-executable","contract":"Hold a suspended process of an installed app package while an entry refuses the same program"}
{"kind":"call","site":"packages/superloop-entry/src/windows/measure/coordinator.rs:& self . program#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"& self . program","callee":"build/superloop-entry-measure","lookup":"configured-external","contract":"Start the running measuring program again as the caller of one measured step"}
{"kind":"call","site":"packages/superloop-entry/src/windows/measure/coordinator.rs:\"cmd.exe\"#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"\"cmd.exe\"","callee":"external:cmd.exe","lookup":"public-command","contract":"Start a waiting child whose parent number a test compares"}
{"kind":"call","site":"packages/superloop-entry/src/windows/measure/probe.rs:own_program () ?#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"own_program () ?","callee":"build/superloop-entry-measure","lookup":"configured-external","contract":"Start the running measuring program again as the descendant of an entered probe"}
{"kind":"call","site":"packages/superloop-entry/src/windows/measure/probe.rs:program#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"program","callee":"external:superloop-entry:tools","lookup":"public-command","contract":"Read whether git and the OpenSSH programs work with the token and the area of an entered process"}
{"kind":"call","site":"packages/superloop-entry/src/windows/exposure.rs:powershell_program () ?#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"powershell_program () ?","callee":"external:powershell.exe","lookup":"configured-external","contract":"Create a process through the management service, register, start or delete a task of a measuring run, or read a system value in one fixed script"}
{"kind":"call","site":"packages/superloop-entry/src/windows/measure/service.rs:\"cmd.exe\"#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"\"cmd.exe\"","callee":"external:cmd.exe","lookup":"public-command","contract":"Start a waiting child that is older than the marker it must not hold"}
{"kind":"delegated-call","identity":"entry-stage-start","caller":"superloop-entry","callee":"build/superloop-entry","path":"packages/superloop-entry/src/windows/start.rs","anchor":"command_line(program, &[\"stage\".to_owned(), pipe.to_owned()])","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Start this program file as the stage of one entry with the finished token, no inherited handle and a small environment"}
{"kind":"delegated-call","identity":"entry-program-start","caller":"superloop-entry","callee":"external:superloop-entry:entered-program","path":"packages/superloop-entry/src/windows/program.rs","anchor":"CreateProcessW(","selector":"launch.program","lookup":"configured-external","execution_host":"Windows owner host","contract":"Start the requested program suspended inside a kill unit with only its three streams, then let it run and carry its exit value"}
{"kind":"delegated-call","identity":"entry-exposure-probe-start","caller":"superloop-entry","callee":"build/superloop-entry","path":"packages/superloop-entry/src/windows/exposure.rs","anchor":"arguments: vec![\"exposure-probe\".to_owned(), name.as_str().to_owned()],","selector":"installed_program","lookup":"configured-external","execution_host":"Windows owner host","contract":"Enter a loop through the installed service with the installed program file as the inner part of the exposure check"}
{"kind":"delegated-call","identity":"entry-exposure-broker-start","caller":"superloop-entry","callee":"build/superloop-entry","path":"packages/superloop-entry/src/windows/exposure.rs","anchor":"create_through_broker(line).and_then(|number| process_token(number, program))","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Have the management service start this program file as a process that ends by itself while its token is read"}
{"kind":"delegated-call","identity":"entry-measure-probe-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/service.rs","anchor":"let program = wide::terminated(&launch.program)?;","selector":"launch.program","lookup":"configured-external","execution_host":"Windows owner host","contract":"Start the measuring program as a probe below the process of its caller with the measured token"}
{"kind":"delegated-call","identity":"entry-measure-contained-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/coordinator.rs","anchor":"container.start(&self.program, &line)?","selector":"self.program","lookup":"configured-external","execution_host":"Windows owner host","contract":"Start the measuring program as a caller in an app container without capabilities"}
{"kind":"delegated-call","identity":"entry-measure-broker-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/probe.rs","anchor":"let number = create_through_broker(&line)?;","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Have the management service start the measuring program as a process that outlives its entry, tries to list the area and ends by itself"}
{"kind":"delegated-call","identity":"entry-measure-exposure-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/probe.rs","anchor":"for point in observe(&program, &line)? {","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Have the management service start the measuring program as a process that ends by itself while an entered probe reads its token"}
{"kind":"delegated-call","identity":"entry-measure-counterpart-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/host.rs","anchor":"observe(&program, &line)","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Have the management service start the protected measuring program with administrator rights as the counterpart of the entered probe; it ends by itself"}
{"kind":"delegated-call","identity":"entry-measure-weakened-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/probe.rs","anchor":"Container::existing()?.start(&program, &line)?","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Create the measuring program suspended in an app container, read its token and end it before it runs"}
{"kind":"delegated-call","identity":"entry-measure-elevated-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/setup.rs","anchor":"ShellExecuteExW(&raw mut request)","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Start the measuring program with administrator rights after the consent of the user and hold its process"}
{"kind":"delegated-call","identity":"entry-measure-ordinary-copy-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/host.rs","anchor":"start_reduced(token.as_handle(), program, line, &lent, &job)?","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Start the protected measuring program with an ordinary copy of the elevated token, read its answers and end its tree"}
{"kind":"delegated-call","identity":"entry-measure-task-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/task.rs","anchor":"START.replace(\"NAME\", &task_name(suffix, ENTRY)?)","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Have the task scheduler start the measuring program once at the ordinary level; it ends with the connection of the coordinator"}
{"kind":"delegated-call","identity":"entry-measure-named-broker-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/probe.rs","anchor":"let made = create_through_named_broker();","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Have the management service, asked by the host name, start the measuring program while an entered probe reads its token; it ends by itself"}
{"kind":"delegated-call","identity":"entry-measure-asked-start","caller":"superloop-entry","callee":"build/superloop-entry-measure","path":"packages/superloop-entry/src/windows/measure/probe.rs","anchor":"elevate(&program, \"probe X4 0\")","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Only with --ask-elevation: ask the person from inside an entry for administrator rights; a started program ends at once"}
{"kind":"meson-call","site":"packages/superloop-entry/meson.build:custom_target#1","sha256":"769c1b3bc50002a10ee0be1ead5e2186628ca5e25997a3f9d8f506c7dfa6a62e","caller":"meson:superloop-entry","owner":"superloop-entry","callees":["external:env","libexec/build-sync"],"lookup":"build-artifact","contract":"Stage the declared binary from the shared workspace artifact without compilation; validate its installed identity and publish changed bytes with the owning version, release group, repository and full source commit","scope_sha256":"16e13ace19d346b981587f4a2205923e299f6f4d41deb70530f955a837f0a707"}
{"kind":"meson-call","site":"packages/superloop-entry/meson.build:find_program#1","sha256":"b62d20523b3020eda924514b28e44088ad53c63f5119c0cbe311ef37a405f3ac","caller":"meson:superloop-entry","owner":"superloop-entry","callees":["external:env"],"lookup":"build-artifact","contract":"Resolve env to invoke the shared artifact staging helper","scope_sha256":"16e13ace19d346b981587f4a2205923e299f6f4d41deb70530f955a837f0a707"}
{"kind":"meson-call","site":"packages/superloop-entry/meson.build:custom_target#2","sha256":"358bb13b64da1ec67e31ffe43c21392ae488d01e3e712ecb3cc9094b1db850a2","caller":"meson:superloop-entry","owner":"superloop-entry","callees":["external:env","libexec/build-sync"],"lookup":"build-artifact","contract":"Stage the declared binary from the shared workspace artifact without compilation; validate its installed identity and publish changed bytes with the owning version, release group, repository and full source commit","scope_sha256":"16e13ace19d346b981587f4a2205923e299f6f4d41deb70530f955a837f0a707"}
{"kind":"meson-call","site":"packages/superloop-entry/meson.build:find_program#2","sha256":"b62d20523b3020eda924514b28e44088ad53c63f5119c0cbe311ef37a405f3ac","caller":"meson:superloop-entry","owner":"superloop-entry","callees":["external:env"],"lookup":"build-artifact","contract":"Resolve env to invoke the shared artifact staging helper","scope_sha256":"16e13ace19d346b981587f4a2205923e299f6f4d41deb70530f955a837f0a707"}
{"kind":"delegated-call","identity":"entry-setup-elevated-start","caller":"superloop-entry","callee":"build/superloop-entry","path":"packages/superloop-entry/src/windows/setup.rs","anchor":"elevate(&program, &parameters(&words))?","selector":"current_exe","lookup":"configured-external","execution_host":"Windows owner host","contract":"Start this program file as the elevated part of setup or remove after the consent of the user, let it begin and return its outcome"}
{"kind":"call","site":"packages/superloop-entry/src/windows/setup.rs:file#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"file","callee":"fixture:superloop-entry:system-tools","lookup":"test-executable","contract":"Run a copy of the command interpreter whose program file a removal moves out of its folder"}
{"kind":"call","site":"packages/superloop-entry/src/windows/setup.rs:\"cmd.exe\"#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"\"cmd.exe\"","callee":"external:cmd.exe","lookup":"public-command","contract":"Start a process that ends before it connects to the waiting part of a setup"}
{"kind":"test-tool","consumer":"superloop-entry","binding":"CARGO_BIN_EXE_superloop-entry","provider":"cargo-target","callee":"build/superloop-entry","suite":"cargo-test","contract":"Cargo supplies the declared binary target to its own package integration tests"}
{"kind":"call","site":"packages/superloop-entry/tests/library_search.rs:env ! (\"CARGO_BIN_EXE_superloop-entry\")#1","caller":"superloop-entry","owner":"SUPERLOOPENTRY","selector":"env ! (\"CARGO_BIN_EXE_superloop-entry\")","callee":"build/superloop-entry","lookup":"test-executable","binding":"CARGO_BIN_EXE_superloop-entry","contract":"Run each refused command of the service strength and compare its named refusal, its streams and its status"}
''']
