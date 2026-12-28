pkg_superloop_cli_common_rust = files(
  'src/bound_roots.rs',
  'src/driver_arguments.rs',
  'src/host_priority.rs',
  'src/lib.rs',
  'src/platform/access.rs',
  'src/platform/channel.rs',
  'src/platform/clock.rs',
  'src/platform/collect.rs',
  'src/platform/confine.rs',
  'src/platform/console.rs',
  'src/platform/dir.rs',
  'src/platform/entry_mark.rs',
  'src/platform/ffi.rs',
  'src/platform/handle.rs',
  'src/platform/identity.rs',
  'src/platform/lock.rs',
  'src/platform/mod.rs',
  'src/platform/named_unit.rs',
  'src/platform/process.rs',
  'src/platform/publish.rs',
  'src/platform/trusted.rs',
  'src/platform/unit.rs',
  'tests/windows_console_visible.rs',
)

pkg_superloop_cli_common_prose = files(
  'README.md',
)

pkg_superloop_cli_common_toml = []

pkg_superloop_cli_common_install = []

pkg_superloop_cli_common_excluded_rust = []

pkg_superloop_cli_common_excluded_prose = []

pkg_superloop_cli_common_excluded_toml = []

pkg_superloop_cli_common_sync_outputs = []

# Machine-readable Meson ledger rows; build-sync checks their measured identities.
dependency_ledger += ['''
{"kind":"package","name":"superloop-cli-common","manifest":"packages/superloop-cli-common/Cargo.toml","tier":0,"release_group":"superloop-cli-common","version_authority":"packages/superloop-cli-common/Cargo.toml"}
''']

# The priority fixture starts a child to inspect inherited scheduling state.
dependency_ledger += ['''
{"kind":"call","site":"packages/superloop-cli-common/src/host_priority.rs:\"/bin/sh\"#1","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"\"/bin/sh\"","callee":"external:/bin/sh","lookup":"configured-external","contract":"Read the child process niceness after the host priority adjustment"}
''']

# The Windows process fixtures start copies of their own test program.
dependency_ledger += ['''
{"kind":"call","site":"packages/superloop-cli-common/src/platform/lock.rs:program#1","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"program","callee":"fixture:superloop-cli-common:self","lookup":"test-executable","binding":"current_exe","contract":"Start a copy of the test program that inherits an open file and outlives its parent"}
{"kind":"external-program","identity":"fixture:superloop-cli-common:self","selector":"current_exe","contract":"Reexecute the same test binary with exact fixture selection as an observed process or a member of a kill unit","callers":["superloop-cli-common"]}
{"kind":"call","site":"packages/superloop-cli-common/src/platform/process.rs:program#1","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"program","callee":"fixture:superloop-cli-common:self","lookup":"test-executable","binding":"current_exe","contract":"Start a suspended copy of the test program as a live process to observe"}
{"kind":"call","site":"packages/superloop-cli-common/src/platform/process.rs:program#2","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"program","callee":"fixture:superloop-cli-common:self","lookup":"test-executable","binding":"current_exe","contract":"Start a suspended copy of the test program with known arguments to read its command line"}
{"kind":"call","site":"packages/superloop-cli-common/src/platform/process.rs:std :: env :: current_exe () . expect (\"program\")#1","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"std :: env :: current_exe () . expect (\"program\")","callee":"fixture:superloop-cli-common:self","lookup":"test-executable","binding":"current_exe","contract":"Start a further test role below a test child to observe its parent and descendants"}
{"kind":"call","site":"packages/superloop-cli-common/src/platform/unit.rs:std :: env :: current_exe () . expect (\"program\")#1","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"std :: env :: current_exe () . expect (\"program\")","callee":"fixture:superloop-cli-common:self","lookup":"test-executable","binding":"current_exe","contract":"Start a descendant of a unit from the same test program to observe membership and limits"}
{"kind":"call","site":"packages/superloop-cli-common/src/platform/console.rs:std :: env :: current_exe () . expect (\"program\")#1","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"std :: env :: current_exe () . expect (\"program\")","callee":"fixture:superloop-cli-common:self","lookup":"test-executable","binding":"current_exe","contract":"Start a descendant in the same console group from the same test program to observe console events"}
{"kind":"call","site":"packages/superloop-cli-common/src/platform/handle.rs:std :: env :: current_exe () . expect (\"program\")#1","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"std :: env :: current_exe () . expect (\"program\")","callee":"fixture:superloop-cli-common:self","lookup":"test-executable","binding":"current_exe","contract":"Start a further process below a test child to observe which inherited objects it receives"}
{"kind":"call","site":"packages/superloop-cli-common/tests/windows_console_visible.rs:program#1","caller":"superloop-cli-common","owner":"SUPERLOOPCLICOMMON","selector":"program","callee":"fixture:superloop-cli-common:self","lookup":"test-executable","binding":"current_exe","contract":"Start a witness in the same console group from the same test program that takes no console signal over"}
''']
