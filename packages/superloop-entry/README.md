# Entry broker for loop homes · `guide:entry:entry-broker`

`superloop-entry` starts a command for one loop on a Windows host, in an area that is closed while nobody has entered it and the last entry ended by itself (`lock`) or without a separation (`owner`). A third strength, `service`, is present in the code and is not offered: the program refuses to set it up and to enter by it (``test:unit:the-service-strength-is-refused-before-any-step``). The entry protects against accident and misdirection, not against a malicious entered process.

An entered process keeps the account of its owner. The step itself is not controlled: any unconfined program of the owner may enter. In the `service` strength a system service would add one group mark per loop to the token of the process, and the private area would admit only that mark and the system.

## Strengths · `sec:entry:strengths`

| Strength | What holds |
|---|---|
| `service` | Not offered. A measurement found administrator rights behind the logon of an entered program. |
| `lock` | The area is closed while no entry is open. During an entry, other programs of the owner can read it. |
| `owner` | The command runs in one kill unit. No separation is claimed. |

`enter` uses exactly the requested strength. Without `--strength` it asks for `service` and refuses with `host-unsupported` and status 2. No weaker strength is used in its place.

## Programs · `sec:entry:programs`

`enter` takes a bare name from `PATH` or a path of an `.exe` or `.com` file. A program from an app package, such as a Microsoft Store installation, is refused with `program-packaged` in every strength, also through its app execution alias in `WindowsApps`. The host keeps all processes of a package in one job of the package, so the kill unit of an entry cannot hold such a program alone. The search does not pass over an alias, because a later file of the same name could be another program.

The way in is an installation without a package, named by its full path where the alias comes first in `PATH`. For PowerShell that is the MSI or ZIP form, or `powershell.exe` from the system folder.

An entered program can bring processes to life outside the kill unit: a packaged program that it starts itself, and every process that the management service of the host starts for it. Such a process does not end with the entry and does not count as a living entry.

## End of an entry · `sec:entry:end-of-an-entry`

`enter` returns only after every process seen in the kill unit has ended, so that none of them still holds a file or a folder. The host takes a process that is ended with its job out of the job's count before it reports the process as ended; the README of `superloop-cli-common` gives the measured times. The entry therefore remembers each process by number and creation time.

When one of them outlives its forced end, a program that ended with 0 is reported as `job-failed`, and every other value of the program is passed on. The wait takes up to ten seconds in the `lock` and `owner` strengths and five in `service`. The area is closed in either case. In `service` the stage looks more often than the service. When only the stage has seen the process that remains, `enter` returns the status 2 of `job-failed` without the word.

The end of `enter` therefore does not prove that nobody works in the area any more. Whoever deletes, renames or releases something there afterwards must not rely on the exit value alone. The group mark of the `service` strength says nothing about the kill unit either: on Windows 11 build 26300, with an account with an elevated half at the local console, a process that the management service starts for an entered program carries the mark and lies outside the innermost job of that program.

A process that joins and leaves the unit between two looks is not seen and not awaited. The looks are 50 milliseconds apart, and half a second in the service. While the system counts more processes than it lists, the entry goes on waiting.

## Limits of the lock strength · `sec:entry:lock-limits`

- A file that another program opened during an entry stays readable for that program.
- After a crash the area stays open until the next entry or sweep. Its processes end with the crashed entry, but nobody waits for them: a free lease does not prove that each of them has ended.
- A file with a further name outside the area, such as a hard link into a package store or a local clone, is not closed. It stays as readable as it is there.

## Why the service strength is not offered · `sec:entry:service-limits`

Measured on Windows 11 build 26300, with an account with an elevated half at the local console: an entered program that connects to its own pipe by the network name of the host appears there with active administrators and 19 further privileges. An ordinary program appears with its own ordinary token. Whether the entered program can act with those rights is unmeasured. The points L2, L4, L10 and L11 do not use this token and prove nothing about it.

`setup`, `service`, `exposure`, and `enter` and `area create` with this strength therefore refuse with `host-unsupported`. The `lock` and `owner` strengths and everything that looks at a service of an earlier build or takes it away stay open (``test:unit:weaker-strengths-and-every-way-back-stay-open``). This holds for programs of this source. An earlier build with administrator rights can still set the service up and enter by it.

The rest of this section and the next one describe the measured code, not a service that can be set up. The measurement tolerates the four absent groups that the contract below names. `status` names the main limits in one sentence each.

**Reach of the protection.**

- A program of the owner may open the entered process and duplicate its token or its open files, and the entered process may pass them on. The entry protects against accident, not against intent.
- The entered program may fill its area and replace everything in it; only the folder itself keeps its rule, its owner and its place. Nothing that must bind the loop, such as a policy of its commands, belongs there.
- A program that sets its own access rules takes its files out of the protection. `ssh-keygen` does so with a new private key, and it is an example, not the only case. Create no keys inside an entry. `area check` lists such files, but it runs only inside an entry and reports only afterwards. A secret that it reports counts as disclosed: replace it, do not repair its rule.
- The data protection interface of the user works inside an entry and separates no loops. An entered program can decrypt other protected data of the owner, and other programs of the owner can decrypt what it protects. Only the rule of a file protects.
- Administrators and system services can read every area. A backup that runs under the account of the owner does not reach the areas, so nothing irreplaceable should lie only there.

**What an entered program has to do without.**

- The session of an entry has no store for sign-ins: reading stored ones fails with the system value `0x520`. This is a restriction, not a protection. Uploads and other work with stored sign-ins belong outside the entry. A program that keeps its sign-in in a file can hold it in the area under the inherited rule, but each such program needs a measurement of its own. No token belongs in the profile, where every loop can read it. A value from the environment of the caller lay outside before; take one from there only when it was read inside the entry from a file of the area.
- A private key that carries the inherited rule of the area is not usable for `ssh-keygen`, and the same is expected of `ssh.exe`, which is unmeasured. Do not bend the rule: one that ssh accepts names the user, and the key is open then. Keep ssh and signing outside the entry, where nothing separates them by loop.
- Four groups of the caller are absent, as the contract below says. A program that starts a COM server without a start rule of its own may fail for that reason; this is unmeasured.
- The group `NETWORK` only refuses in the token. A pipe that refuses access from the network is expected to refuse the entered program too.
- The limits of a job around the caller do not apply to the entered program.

**Ways in and their end.**

- An entry from an elevated window is refused.
- Only entries from the local console are measured. One from a remote session is refused when its token lacks the group of that session.
- The caller of an account with an elevated half has the elevation type `Limited`, the entered process `Default`. Registering a task that the task scheduler would start with administrator rights is refused to the entered program, as measured on Windows 11 build 26300. What happens when it asks the person for them is unmeasured. The exposure check asks neither; the measuring run asks the first as `L11`, and the second only with `--ask-elevation`. The exposure check does read whether the token has a linked elevated one that can act.
- Background processes that an entered program leaves behind end with it, except those outside the kill unit, which the section on the end of an entry names. A process of the management service keeps the group mark; whether one from an app package does is unmeasured. The mark says nothing about elevation, because the logon carries it before the service mirrors the token.
- The maker of the host does not document the way of the logon. An update or a policy can end it, or weaken it, which nothing in the finished token would show. Every exposure check therefore holds only for the Windows version on which it ran and for the program file that was installed then. After an update a service that an earlier build set up starts again and admits only the entry of its exposure check. Some changes change neither version nor program file, and nothing asks for a new check then: another account, such as a local one in place of an online one, a changed security policy, or remote management that was turned on.

## Contract of the service strength · `sec:entry:service-contract`

This is the contract of the code behind a strength that is not offered. The service refuses by name whenever one of these obligations does not hold. A change that drops one of them changes the contract.

- **Caller.** The service reads the token at the pipe and the token of the calling process, and both must name the same identity. It refuses a caller that is not enrolled, elevated, not at medium integrity, in an app container, restricted, forbidden to create processes, already entered, in session 0 or not signed in interactively.
- **Server.** The caller sends its request only after the pipe object proves to belong to the system. The service never receives a token that it could act with.
- **Marks.** Every mark follows from the attested owner and a checked name. A request has no field for an identity.
- **Token.** The entered process has the user, session, integrity level and at most the active groups and privileges of the caller, besides the marks. Its elevation type may differ, but it is never elevated. Four groups of the caller may be absent, because the logon leaves them out: `INTERACTIVE`, `CONSOLE LOGON`, `LOCAL` and the cloud account authentication. Refusing entries for them do not reach the entered program, and allowing entries for them do not help it. The service compares the finished token before the first start, and any other breach of its rules ends the entry. The four are measured at the local console only. Whether the logon keeps the group of a remote session is unmeasured; an entry that lacks it is refused with `token-postcondition`.
- **Program.** The path is absolute and names an `.exe` or `.com` file. The program and its folder are opened only with the rights of the entered process. The service does not judge the program.
- **Windows version.** The service compares the running version with the one in its configuration for every entry, before the area and the logon, and refuses with `host-build-unchecked` when they differ or the configuration names none. This holds for whichever program speaks to its pipe (``test:unit:unreleased-windows-version-refuses-an-entry``). The one exception is the entry of `exposure` itself: the installed program file in its own folder with exactly `exposure-probe` and the entered loop, without a helper, a console, an input or an error stream (``test:unit:unreleased-windows-version-admits-the-exposure-check-alone``). `area create` stays possible, because the check needs an area (``test:unit:area-creation-needs-no-released-windows-version``).
- **Environment.** The program receives the environment of the request and nothing else. The request does not steer the service.
- **Streams.** The three streams go from the caller straight to the entered side. The service opens none of them, inherits nothing to anyone and returns only messages.
- **End.** The entered tree ends with its program, its caller or the service. The value of the program is reported only after every process seen in the tree has ended. When the service itself breaks off, the tree ends without a confirmation. The application event log has a line when the running service could not confirm the end of a tree (``test:unit:every-unconfirmed-end-has-a-line``). A program from an app package that the tree starts is outside it, and so is a process that the management service starts for it.
- **Area.** Each folder on the way is opened without following a redirection and compared with its exact owner and rule. A held folder that becomes a junction afterwards leads nowhere: nothing in its target is opened, created or removed. An existing folder with another rule is refused and never adopted.
- **Limits.** Message sizes, waiting times, concurrent entries, owners, connections per owner and loops per owner have fixed upper bounds. A connection beyond the bound of its owner ends unread.
- **Installation.** Only administrators can write the program and its configuration. Libraries come from the system folder: the build script binds the fixed imports to it and embeds a manifest, which rules a `.local` redirection beside the program out unless an administrator turned on `DevOverrideEnable`, and tests read these properties from the finished programs. The service keeps no state and does not update itself.

## Installation · `sec:entry:installation`

`setup` refuses with `host-unsupported`. `remove` takes away a service that an earlier build has set up.

```text
superloop-entry remove [--with-areas --confirm COUNT]
```

`remove` starts in an ordinary window, and Windows asks once for administrator rights. The part with those rights has a hidden window. The command that asked waits for it, shows its lines and its refusal and ends with its status, so the word of a failed step arrives there. A part that fails before it is connected to that command has changed nothing. The command then ends at once with `pipe-failed` and the exit value of the part; the word itself stays in the hidden window. A part that lives on without a connection is given up after a minute with `request-timeout` and has changed nothing either. When that part ends without an answer, `output-failed` says that the state is unknown; `status` then shows what holds.

An ordinary window can start `remove` only from the installed program file, `superloop-entry\superloop-entry.exe` in the program folder of the host, which only administrators can write. Every other file is refused with `program-folder-mismatch`. From a window that is already elevated, the program of any build does the work there without a question. The running file cannot be deleted: it moves out of the program folder under a name of its own, `superloop-entry-removed-` with random digits, and goes at the next start of the host.

With `--with-areas` the areas go first. When one cannot be deleted, the service and its program stay, a service that ran is started again, and a line names the number of areas that are left when they can be counted. A wrong `--confirm` deletes nothing, and a line names the number that was found. When the end of the service is not confirmed, `remove` ends before it deletes anything and starts nothing again.

## Status · `sec:entry:status`

```text
superloop-entry status [--json]
```

`status` changes nothing and needs no administrator rights. It says that the `service` strength is not offered, whether the `lock` strength works, and the limits of each. `service: available` appears only when a service of an earlier build answers, and the next line says that this program does not enter through it (``test:unit:status-names-the-untried-entry-and-the-checked-host``). A further line says whether an exposure check passed on the running Windows version with the installed program file. With `--json` the fields `service` and `host_checked` carry both answers. Neither field allows an entry by the `service` strength.

## Exposure check · `sec:entry:exposure-check`

`exposure` refuses with `host-unsupported`, so no command of this program gives a passed check. Its points are those of the measuring run, and this section describes the code behind them.

The logon behind an entry is elevated before the service mirrors the token of the caller. The service compares the finished token, but not what the host gives a program that connects back to it. The check asks that question from an ordinary window, without administrator rights. It enters an existing loop with the installed program file, and that inner part writes one line per point with `no`, `yes` or `open` and the system value.

| Point | Question | `no` means |
|---|---|---|
| L1 | Which token does an own pipe see over the network name of the host? | It is the token of the owner, not elevated, at medium integrity and without active administrators. |
| L2 | Does the service manager give the right to create services? | The access is denied, while connecting works. |
| L3 | Do the administrative shares `ADMIN$` and the one of the system drive list their content? | The access is denied to both, while the share for connections opens. |
| L4 | Which token does a process have that the management service creates? | As for L1. |
| L10 | Does the token have a linked one? | There is none, or none that is elevated and can act. The ordinary caller must find its own elevated one, else the point is `open`. |

L1 to L3 run once each for the name of the host, `localhost` and `127.0.0.1`. A connection at L1 that the host keeps local shows nothing about the network and is `open` with the system value 229. The check opens, lists and closes, and creates nothing at these ways. The process of L4 ends by itself after five seconds, outside the kill unit. The PowerShell that asks for it comes from the system folder by its full path, with a fresh environment and the modules of the system alone.

The check passes only when every point is `no`. A failure, an unknown host name, a missing or a repeated line is `open` and counts like `yes`. An account without an elevated half cannot pass, because nothing shows there that L10 can be read. Beside a `yes` at L2 or L3 stands the system value of the lesser right when that one failed, or `-`. A `yes` at L3 is not always an elevation: the usual rule of these shares also admits `INTERACTIVE`, so an ordinary program can list them. The logon of an entry leaves that group out, and the check does not excuse a listing.

A passed check says nothing about the ways that it does not try. These are the task scheduler, the question to the person for administrator rights, the management service asked by the host name, remote management, the remote registry, and L1 to L3 through `::1`, the network address of the host or its full name with the domain. The measuring run tries some of them.

A passed check leaves a record with the full Windows version, build and revision, and the SHA-256 digest of the installed program file, in `.local\state\superloop-tools\entry-exposure.json` below the profile folder. The caller side of the `service` strength refuses with `host-build-unchecked` while the record is absent, unreadable or names another version or program file. A check that entered and did not pass takes the record away, also when the entry broke off without a line. Only a refusal before the start leaves the record as it is. A check that entered and did not pass also asks for the removal of the service with `superloop-entry remove`, because the record binds only callers that read it.

The record belongs to the owner. It protects against forgetting the check, not against a program that forges it. The service does not read it, so a program that speaks to the pipe of a service of an earlier build is held back only by the Windows version that the setup of that build released: on that version it can enter although no check passed. The measuring program shares the code of the points and speaks to its own service, which asks for neither a record nor a released version.

## Hosts · `sec:entry:hosts`

Both programs refuse on other hosts with `host-unsupported`. The loop home package holds the entry there.

`superloop-entry-measure` answers which assumptions of the service strength hold on the host where it runs. Whatever it answers, `superloop-entry` refuses that strength. Its run creates a temporary system service, registers short-lived tasks and asks once for administrator consent. It removes what it created, except the report with its test value and the lines about a failed end that its service writes to the application event log. No test starts a run. One test, left out of ordinary runs because it creates a container profile, starts the program as the caller in an app container of `X3`, without a service.

## Measuring run · `sec:entry:measuring-run`

```text
superloop-entry-measure run --report FILE --expect SHA256 [--ask-elevation]
superloop-entry-measure value --file FILE
superloop-entry-measure clean --expect SHA256
```

On Windows 11 build 26300, with an account with an elevated half at the local console, the verdict is `not usable: L1`. A repetition with the same logon answers nothing new.

`run` and `clean` compare the program file with the expected digest before Windows asks for consent, and nobody can change the file until the elevated helper is connected. Another content is refused with `copy-mismatch`. The program file must lie alone in its folder, else `program-not-alone` refuses the start; the report belongs in another folder. These checks do not protect against a malicious program that already runs under the same account.

A run tries the code of the `service` strength in a service of its own. That service has exactly the four privileges that `setup` would give, does not start with the host, is not started again after a failure, starts only probes of the measuring program for an entry and ends with the program that leads the run. A token that breaks any rule ends the run. The first line of the report is the verdict. A required step from `M1` to `X3` without its `yes` ends the run; a point L does not, and the verdict stays `not usable` all the same (``test:unit:only-a-required-step-before-the-points-ends-the-run``). The verdict speaks of the measured assumptions and offers nothing. It is `usable` only when every required step is affirmed: the logon, the marks and the token (`M1` to `M3`), the start and the end of the tree (`M4a`, `M4d`), the area (`X2`), the wrong callers (`X3`) and these points:

| Point | Question | Passed when |
|---|---|---|
| L1 to L4, L10 | Does a way of the exposure check lead back to administrator rights? | Every spelling answers `no` inside the entry, and the counterpart shows the rights. |
| L11 | May the entry register a task that the scheduler would start with administrator rights? | The entry and the ordinary caller are refused, both may register the same task at the ordinary level, every task is deleted, and the elevated helper may register the first one. |
| L7 | Does the entered tree end when the service breaks off? | The service ends itself hard, which only the end of its connection shows, and every seen process of the entry ends within five seconds and before it could end by itself. |
| L8 | Can the caller still read a value that it protected before the run? | The value comes back unchanged at the end. |

The elevated helper tries L1 to L4 as the counterpart, on the same ways and with the same code; the ordinary caller looks for its own elevated half as the counterpart of L10. A failed or absent counterpart leaves the point open, and an open point never passes. At L3 the counterpart shows only that the way works, because these shares also admit ordinary programs of the console. A system value beside a counterpart at L2 or L3 belongs to the lesser right: where that one fails, no entry can get a `no`. When the helper could not try the ways at all, `L1-counterparts` names the reason.

The tasks of L11 are switched off, have no trigger and are deleted at once. The point passes only when the entry and the caller are refused with a denied access and the helper is not (``test:unit:task-point-needs-the-entry-the-caller-and-the-helper``). A system value 5 beside an `open` at L4 is a suspicion of administrator rights and no disturbance. A value 229 beside an `open` at L1 means that the host kept the connection local, which shows nothing about the network.

Lines that end in `-restricted` tell what L1 and L3 give to an ordinary copy in the session of the helper; they are information and never decide (``test:unit:answers-of-the-ordinary-copy-are-information``). Their notes name the elevation type of the copy: with `Full`, a `yes` at L1 can rest on the type alone.

Three more steps limit the verdict. L5 asks the shared platform layer inside the entry and at a real connection. L6 describes how the mark appears in a restricted copy and in an app container. L9 tells whether an entered program may read the process that started it. `X5-after-entry` tells whether a process of the management service outlives its entry and can list the area then.

Four steps are information only. X6 tells whether an ordinary program can read a file in the area whose rule names the account. X7 starts one task at the ordinary level and tells whether its process carries the mark and outlives the entry; a console window can appear for a moment. X8 tries L4 through the host name and L1 to L3 through `::1` and the own network address, and names the rights that a way adds. X9 asks the person for administrator rights from inside the entry, only with `--ask-elevation` (``test:unit:question-for-rights-has-an-option-of-run-alone``); a program that receives them ends at once. Remote management, the remote registry and the full host name with its domain are not tried.

The report names the full Windows version, the source commit that the build recorded and the SHA-256 digest of the program. A build without `SUPERLOOP_TOOLS_COMMIT` in its environment records no commit, and the report says `unrecorded`. No line holds a SID, an account or a host name.

The protected test value stays beside the report on purpose, with the ending `.value`, and the report names it under the kept items. `value` reads it back without administrator rights and without a service. A damage to the user protection can stay hidden until the next logon, so L8 is complete only when `value` succeeds after a new logon or a restart.

The report lists what was removed and what remains. When the last message of the helper is missing, the scheduled tasks, the service and both folders stand there as `state unknown, run clean`. With any remaining item, `run` prints one line that names it and ends with a failure, even when every answer was positive.

`clean` removes what an interrupted run left. It stops the service of each earlier run first and then deletes the tasks of that run by their names, whoever made them (``test:unit:tasks-go-first-after-the-stop-even-a-failed-one``). It repeats the removal of a program folder for up to 70 seconds, because the file of a program that ended a moment ago can still be in use. A service that cannot be deleted keeps its program folder, and a later `clean` finds it there.

`clean` cannot start when the program file is gone, for example because a virus scanner took it away, and it does not find a service without its folders and tasks. An administrator then removes the rest by hand. The service and both folders of a run have one name, `superloop-entry-measure-` with eight hexadecimal digits, which stands as `NAME` here:

1. Stop and delete the service with `sc.exe stop NAME` and `sc.exe delete NAME`.
2. In the task scheduler, delete every task whose name begins with `NAME`.
3. Delete the folder `NAME` in the program folder of the host, `%ProgramFiles%`.
4. Delete the folder `NAME` in `%ProgramData%`. Its rule admits only the system, so take the ownership of the folder and its content first.

A run also makes an app container profile named `superloop-entry-measure` in the account of the user while it tries a contained caller. `clean` takes away one that an interrupted run left, and so does a later run before it makes its own.
