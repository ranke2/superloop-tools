pkg_lane_lifecycle_rust = files(
  'src/dead_pid.rs',
  'src/execution_settings.rs',
  'src/lib.rs',
  'src/model_selection.rs',
  'src/observation.rs',
  'src/monitor_lock.rs',
  'src/windows/mod.rs',
  'src/windows/step.rs',
  'src/windows/storage.rs',
  'tests/windows_step.rs',
)

pkg_lane_lifecycle_prose = files(
  'README.md',
)

pkg_lane_lifecycle_toml = []

pkg_lane_lifecycle_install = []

pkg_lane_lifecycle_excluded_rust = []

pkg_lane_lifecycle_excluded_prose = []

pkg_lane_lifecycle_excluded_toml = []

pkg_lane_lifecycle_sync_outputs = []

# Machine-readable Meson ledger rows; build-sync checks their measured identities.
dependency_ledger += ['''
{"kind":"package","name":"lane-lifecycle","manifest":"packages/lane-lifecycle/Cargo.toml","tier":1,"release_group":"lane-lifecycle","version_authority":"packages/lane-lifecycle/Cargo.toml"}
''']

dependency_ledger += ['''
{"kind":"call","site":"packages/lane-lifecycle/src/lib.rs:\"/usr/bin/sleep\"#1","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"\"/usr/bin/sleep\"","callee":"external:/usr/bin/sleep","lookup":"configured-external","contract":"Block for the specified duration until completion or signal"}
{"kind":"call","site":"packages/lane-lifecycle/src/lib.rs:\"/usr/bin/sleep\"#2","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"\"/usr/bin/sleep\"","callee":"external:/usr/bin/sleep","lookup":"configured-external","contract":"Wait for the synthetic attempt-end file during a zero-exit terminal-error test"}
{"kind":"call","site":"packages/lane-lifecycle/src/lib.rs:\"/bin/sh\"#1","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"\"/bin/sh\"","callee":"external:/bin/sh","lookup":"test-executable","contract":"Record the child process group and leave a delayed background marker to prove isolated group cleanup"}
{"kind":"call","site":"packages/lane-lifecycle/src/lib.rs:\"/usr/bin/mkfifo\"#1","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"\"/usr/bin/mkfifo\"","callee":"external:mkfifo","lookup":"test-executable","contract":"Create a FIFO fixture to prove charter observation does not wait for a writer"}
{"kind":"call","site":"packages/lane-lifecycle/src/lib.rs:\"/usr/bin/mkfifo\"#2","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"\"/usr/bin/mkfifo\"","callee":"external:mkfifo","lookup":"test-executable","contract":"Create a nonregular backend-evidence fixture for observation recovery"}
{"kind":"call","site":"packages/lane-lifecycle/src/windows/storage.rs:\"cmd\"#1","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"\"cmd\"","callee":"external:cmd","lookup":"public-command","contract":"Create a directory junction fixture on Windows"}
''']

dependency_ledger += ['''
{"kind":"call","site":"packages/lane-lifecycle/src/windows/step.rs:command . get_program ()#1","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"command . get_program ()","callee":"external:lane-backend","lookup":"configured-external","setting":"LANE_BACKEND_ARGV","contract":"Reference command that is never started; it collects the complete environment of the step child"}
{"kind":"call","site":"packages/lane-lifecycle/src/windows/step.rs:command . get_program ()#2","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"command . get_program ()","callee":"external:lane-backend","lookup":"configured-external","setting":"LANE_BACKEND_ARGV","contract":"Reference command that is never started; it shows whether a command lists its cleared environment"}
{"kind":"call","site":"packages/lane-lifecycle/src/windows/step.rs:program#1","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"program","callee":"fixture:lane-lifecycle:self","lookup":"test-executable","binding":"current_exe","contract":"Reexecute the same test binary with exact fixture selection and an explicit role as the child of a step; every other program named here is refused before a start or never started"}
{"kind":"call","site":"packages/lane-lifecycle/tests/windows_step.rs:std :: env :: current_exe () . expect (\"test executable\")#1","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"std :: env :: current_exe () . expect (\"test executable\")","callee":"fixture:lane-lifecycle:self","lookup":"test-executable","binding":"current_exe","contract":"Run the refused and the complete steps in a child whose environment names the fixture as runs root, so the parent can observe what a refusal left unchanged; the complete steps list the tests of the same binary as their backend"}
''']

dependency_ledger += ['''
{"kind":"call","site":"packages/lane-lifecycle/src/execution_settings.rs:& words [0]#1","caller":"lane-lifecycle","owner":"LANELIFECYCLE","selector":"& words [0]","callee":"external:lane-backend","lookup":"configured-external","setting":"LANE_BACKEND_ARGV","contract":"Validated backend_argv selected by claude, codex, or agy; retain settings evidence and resolved executable before allocating run state"}
{"kind":"data","identity":"driver-capacity-attempts","writer":"lane-lifecycle","readers":["external:orchestrator"],"format_authority":"packages/lane-lifecycle/README.md","format_contract":"capacity-attempts.txt records attempt number, provider capacity result, selected backoff and measured wait, with terminal report annotation; retries retain the captured thread and the original step budget","sites":[{"path":"packages/lane-lifecycle/src/lib.rs","anchor":"capacity-attempts.txt"}],"owner":"LANELIFECYCLE"}
{"kind":"data","identity":"driver-model-selection","writer":"lane-lifecycle","readers":["lane-lifecycle"],"format_authority":"packages/lane-lifecycle/README.md","format_contract":"model-selection.json records selected and requested model, basis, catalogue and last explicit replacement under the step lock","sites":[{"path":"packages/lane-lifecycle/src/model_selection.rs","anchor":"model-selection.json"}],"owner":"LANELIFECYCLE"}
''']
