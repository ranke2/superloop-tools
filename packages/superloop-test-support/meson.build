pkg_superloop_test_support_rust = files(
  'src/lib.rs',
  'src/stand_in.rs',
  'src/stand_in_main.rs',
  'src/tests.rs',
  'tests/stand_in_program.rs',
)
pkg_superloop_test_support_prose = files('README.md')
pkg_superloop_test_support_toml = []
pkg_superloop_test_support_install = []
pkg_superloop_test_support_excluded_rust = []
pkg_superloop_test_support_excluded_prose = []
pkg_superloop_test_support_excluded_toml = []
pkg_superloop_test_support_sync_outputs = []

# Built and versioned, deliberately never installed: tests publish copies of the program.
pkg_superloop_test_support_sync_stand_in = custom_target(
  'sync-superloop-test-stand-in',
  output: ['superloop-test-stand-in', 'superloop-test-stand-in.build.json'],
  input: workspace_build,
  command: [find_program('env'), workspace_sync, '--artifact', meson.project_build_root() / 'cargo-superloop-test-stand-in', build_identity_args, '--domain', domain, cargo.full_path(), root_manifest, 'superloop-test-support', 'superloop-test-stand-in', '@OUTPUT0@'],
  build_by_default: true,
)
pkg_superloop_test_support_sync_outputs += pkg_superloop_test_support_sync_stand_in

dependency_ledger += ['''
{"kind":"package","name":"superloop-test-support","manifest":"packages/superloop-test-support/Cargo.toml","tier":0,"release_group":"test-support","version_authority":"packages/superloop-test-support/Cargo.toml"}
{"kind":"program","identity":"build/superloop-test-stand-in","output":"packages/superloop-test-support/superloop-test-stand-in","package":"superloop-test-support","version_authority":"packages/superloop-test-support/Cargo.toml","form":"rust","installation_class":"build","cargo_binary":"superloop-test-stand-in","callers":["release-suite","superloop-test-support"]}
{"kind":"call","site":"packages/superloop-test-support/src/lib.rs:\"/usr/bin/cp\"#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"\"/usr/bin/cp\"","callee":"external:/usr/bin/cp","lookup":"configured-external","contract":"Copy staged bytes to the fixture destination without reflinks or target-directory redirection; wait for the writer and verify bytes, mode and identity"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:\"/bin/sleep\"#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"\"/bin/sleep\"","callee":"external:/bin/sleep","lookup":"test-executable","contract":"Hold an inherited writable staging or control descriptor until explicitly killed and reaped"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:& published#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& published","callee":"external:test-support-published-fixture","lookup":"test-executable","contract":"Execute the newly published script while the separate staging writer remains held"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:& control#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& control","callee":"external:test-support-published-fixture","lookup":"test-executable","contract":"Refuse execution while the control image is writable"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:& control#2","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& control","callee":"external:test-support-published-fixture","lookup":"test-executable","contract":"Execute the same control image after its writer has been reaped"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:Path :: new (& system) . join (\"System32\") . join (\"sort.exe\")#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"Path :: new (& system) . join (\"System32\") . join (\"sort.exe\")","callee":"external:windows-sort","lookup":"test-executable","contract":"Hold every inheritable handle while waiting for end of input until explicitly killed and reaped"}
{"kind":"call","site":"packages/superloop-test-support/src/tests.rs:image#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"image","callee":"external:test-support-published-fixture","lookup":"test-executable","contract":"Start a published copy of the unit-test program that lists its tests, and refuse it while its image is writable"}
{"kind":"call","site":"packages/superloop-test-support/tests/stand_in_program.rs:\"remote-shell\"#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"\"remote-shell\"","callee":"build/superloop-test-stand-in","lookup":"test-executable","binding":"CARGO_BIN_EXE_superloop-test-stand-in","contract":"Answer a call found through PATH under the replaced program's name"}
{"kind":"call","site":"packages/superloop-test-support/tests/stand_in_program.rs:& program#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& program","callee":"build/superloop-test-stand-in","lookup":"test-executable","binding":"CARGO_BIN_EXE_superloop-test-stand-in","contract":"Refuse a call that no case matches"}
{"kind":"call","site":"packages/superloop-test-support/tests/stand_in_program.rs:& program#2","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& program","callee":"build/superloop-test-stand-in","lookup":"test-executable","binding":"CARGO_BIN_EXE_superloop-test-stand-in","contract":"Answer after the table is replaced"}
{"kind":"call","site":"packages/superloop-test-support/tests/stand_in_program.rs:& program#3","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"& program","callee":"build/superloop-test-stand-in","lookup":"test-executable","binding":"CARGO_BIN_EXE_superloop-test-stand-in","contract":"Answer a version call from the table under the replaced program's name"}
{"kind":"call","site":"packages/superloop-test-support/tests/stand_in_program.rs:PROGRAM#1","caller":"superloop-test-support","owner":"SUPERLOOPTESTSUPPORT","selector":"PROGRAM","callee":"build/superloop-test-stand-in","lookup":"test-executable","binding":"CARGO_BIN_EXE_superloop-test-stand-in","contract":"Report the version record under its own name"}
{"kind":"test-tool","consumer":"superloop-test-support","binding":"CARGO_BIN_EXE_superloop-test-stand-in","provider":"cargo-target","callee":"build/superloop-test-stand-in","suite":"cargo-test","contract":"Cargo supplies the declared binary target to its own package integration tests"}
{"kind":"meson-call","site":"packages/superloop-test-support/meson.build:custom_target#1","sha256":"f7fc3e4a9d45b19d4d019d08728f73b81bed99ee65b1c18cd1a1f525825a80a5","caller":"meson:superloop-test-support","owner":"superloop-test-support","callees":["external:env","libexec/build-sync"],"lookup":"build-artifact","contract":"Stage the declared binary from the shared workspace artifact without compilation; validate its installed identity and publish changed bytes with the owning version, release group, repository and full source commit","scope_sha256":"b5767badd2cbb09721c1ba1dca82b449bccc1c570363ffbb6fa00ef4da198bed"}
{"kind":"meson-call","site":"packages/superloop-test-support/meson.build:find_program#1","sha256":"b62d20523b3020eda924514b28e44088ad53c63f5119c0cbe311ef37a405f3ac","caller":"meson:superloop-test-support","owner":"superloop-test-support","callees":["external:env"],"lookup":"build-artifact","contract":"Resolve env to invoke the shared artifact staging helper","scope_sha256":"b5767badd2cbb09721c1ba1dca82b449bccc1c570363ffbb6fa00ef4da198bed"}
''']
