# `superloop-cli-common` · `guide:clicommon:superloop-cli-common`

This tools-only tier-0 crate groups helpers used by several commands:

- `bound_roots` reads run records beneath a held directory and process state from the host: `/proc` on Unix, process handles on Windows. A lock can record a process with its start time, on Windows the creation time in 100-nanosecond steps. A reused identifier then counts as ended when the host shows another start time. A refused observation stays unknown and counts as live; without elevation that is the rule on Windows for services under other accounts. A lock without a start time cannot show reuse. Callers supply the runs-root capability; the module does no root-path discovery.
- `driver_arguments` interprets explicit driver option words and candidate paths. It handles clustered short options, attached values, the shared argument boundary and effective runs-root selection. Registry matching and settings custody remain with callers.
- `host_priority` reads and applies the inherited host-priority marker for entry and descendant processes. Windows has classes instead of an additive scale: 0 stands for the normal class and above, 10 for below-normal and lower, and a higher request is refused. A lowered process can get no processor time there while programs of the normal class occupy every processor; the section on processes, units and clocks states the consequence.
- `platform` holds the Windows system calls of the workspace behind named operations: held directories, access rules, identities, checked descents, objects passed between processes, publication, locks, kill units and their names, process state, clocks, console signals, bounded runs, attested channels and confined starts. The component name rule and the durability vocabulary exist on every host; the other operations exist on Windows only.

The machine JSON record and command runners are specified by `superloop-machine-output`. Staged file writes are specified by `superloop-file-publication`. The tools publication manifest reader is owned by `superloop-publication-profile`, and the pure selection plan by `superloop-publication-selection`.

## Platform operations on Windows · `sec:clicommon:platform-operations`

This section is the standing contract of `platform` on Windows. An operation that cannot hold its property refuses by name; none reports a weaker result as the requested one. Every operation returns the host's error with the name of the failed operation. The error's own text leaves the host's reason to its source; `platform::detail` gives both.

System calls, native declarations and unstable compiler switches stay out of the rest of the package; a test reads the sources and enforces this.

### Names and directories · `sec:clicommon:names-and-directories`

`validate_component` accepts a name only if Windows stores and reopens it as one component. It refuses separators, stream colons, device names and final dots or spaces with `name-not-representable`, and shortens nothing. Lookup ignores case, so callers compare `FileIdentity` and not spellings.

`dir::Dir` holds a directory by handle and opens everything below it one component at a time. A symbolic link, junction, mount point, cloud placeholder or other reparse point is refused at every level, including the root's own path. A synchronization client that keeps ordinary files leaves no mark and is not recognized.

A root lies below a drive letter on local NTFS. Network shares, substituted drives, FAT, exFAT and `ReFS` are refused. `Dir::open_root` asks for the right to write; `Dir::open_root_with` takes the rights that the caller names.

A held directory can be neither renamed nor removed, also by its own process, and several values can hold it at once. Callers close their values before they remove or publish the directory. No held value carries the right to delete.

`Dir::remove` frees the name at once for files whose readers share deletion. Running programs, mapped files and objects held without shared deletion end in `Busy`. A link is refused and stays in place.

`Dir::remove_expected` removes a file only if it is the object that the caller names by its `FileIdentity`. Comparison and removal act on one handle that excludes renaming and deletion by others, so the name does not pass to another file in between; the test takes the two steps apart to try the exchange (`test:unit:expected-removal-excludes-an-exchange-after-the-comparison`). Another file under the name ends in `Changed` and stays (`test:unit:expected-removal-keeps-another-file-under-the-name`). Of a file with several names only the given one goes (`test:unit:expected-removal-takes-one-name-of-the-file`).

A `FileIdentity` identifies an object only while a handle keeps it open.

`Dir::open_drive_root` holds the root of a drive for reading its rule and for the descent; it takes only the form `X:\`. `Dir::hold_file` keeps others from writing, deleting, renaming or replacing a file while it is read. It locks neither attributes nor the access rule, and a writable mapping made earlier is not excluded. `Dir::remove_link` removes a symbolic link or a junction itself and never opens the target. `Access::ReadPreserving` reads without updating the last access time, or fails; on Windows 11 build 26300, which updates the time for ordinary reads, it stays as it was. Equal `dir::ChangeStamp` values do not exclude a writer that still holds its handle, nor a deliberate one. `dir::stored_path` names an open object for reports and is no substitute for its handle.

`Dir::open_granted` and `dir::open_granted_file` open an object by its path for a process that may not open the directories above it, and only under the rule that the caller names. No directory above is judged. The host's own path of the held object must be the given one, so a link above and an 8.3 short name are refused (`test:unit:granted-open-refuses-links-and-other-path-forms`). A drive of `subst` stands for another path and fails the same comparison (`test:unit:granted-path-comparison-refuses-a-substituted-drive`); that test uses invented device names, and no test opens an object through such a drive. Owner and complete rule must equal the named one (`test:unit:granted-object-opens-below-a-closed-parent`). The call in a container is unmeasured; an ignored test holds that measurement (`test:unit:container-opens-granted-objects-below-closed-parents`).

### Access rules and identities · `sec:clicommon:access-rules-and-identities`

`access` creates files and directories with a protected list of allowing entries from their first moment, and `verify_exact` compares owner, protection and the complete list. Protected objects are created in their final directory; a moved object keeps the rule of its origin.

The owner can always change a rule, unless an entry for the owner's rights limits it, as in `AccessPolicy::loop_area`. `SYSTEM`, administrators, backup and index services can read regardless of it. A directory's rule does not shield the objects inside, so each protected object carries its own.

`grant` and `revoke` change one entry on one held object. Windows stores equal allowing entries once, so a grant whose entry is already present is refused and changes nothing; otherwise the withdrawal of one holder would end the access of the other. Existing children gain nothing from a grant, and children created under a subtree grant keep the inherited entry after the withdrawal. Windows marks that entry as inherited only if the directory's list carries the auto-inheritance mark. An `AccessPolicy` does not carry it, but another tool can set it, and `grant` and the withdrawals keep it. An equal grant on a child with an unmarked entry is refused until `apply` replaces the child's complete rule; beside a marked entry it is stored separately. Callers serialize changes to one object and keep it open between grant and withdrawal. A grant that fails after writing removes its entry again, or reports that the entry may remain.

`revoke_principal` removes every own allowing entry of one principal from one held object and returns their number, for a caller whose grants outlived the process that held their marks. Success proves that the rule names the principal in no entry, and a repeated call returns zero. An object without a list, an entry type that the module does not interpret and an entry that denies the principal something are refused with `NotWithdrawable`, and nothing changes. Children are not touched: each is held and cleaned by itself. An entry that a subtree grant passed on counts as the child's own if the directory's list carries no auto-inheritance mark. With that mark the entry is marked as inherited: it stays on the child, also after the directory is cleaned, and is named in `EntryInherited` after the own entries are gone. `apply` with the child's complete rule removes it. The call takes no lock, so its callers serialize it with starts and ends that change the same object.

`AccessPolicy::with_entry` adds one entry for a further principal and refuses a principal that the rule names already. `AccessPolicy::shared_folder` lets a participant fill and empty a directory together with its owner. Neither the name nor the owner of an entry there proves who made it, and whoever may create files can turn the empty directory into a link. `Dir` refuses to open such a link. A value that was held before does not reach the target either: on Windows 11 build 26300 the host refuses every open, creation and move into the directory through it, measured with a junction. The same holds for `drop_box`. A participant can therefore stop the steps through a held value but not redirect them. A path from `Dir::current_path` follows the link into the participant's target: what is opened by it needs a comparison of identities with the held value, and a use that allows none, such as the working directory of a start, is not protected. That a container replaces the owner's children there, as the rule states, is unmeasured.

`observed` reads a rule as a value for comparison, and `ObservedRule::to_policy` states it again or refuses. `verify_only_trusted_can_read` finds readers and `verify_only_trusted_can_replace` finds writers; neither covers the other. `verify_only_trusted_inherit` judges what a directory passes on to new children. `grants` reports whether one entry gives a principal a complete right, which does not prove the access of a token.

`create_new_inheriting` creates a file under the rule that its directory passes on. A directory that passes nothing on is refused with `NothingInherited`, because the host would apply the default rule of the creating token. The constructors pass entries on only after `for_subtree`, except `loop_area`, whose entries reach below the folder from the start; an entry added with `with_entry` has the reach that the caller names.

`AccessPolicy::loop_area` states the rule of a loop's private area for the loop's mark, as the entry service creates it: `SYSTEM` owns the folder, the mark fills it without the right to delete, move or rule it, and an entry for the owner's rights keeps the account from changing the rule of what lies below. `open_area` holds that folder although the folders above it are closed to the caller. It follows no link, takes the path only in the host's own spelling apart from the case of ASCII letters, and compares owner and complete rule at the handle; an entry for the account itself is refused. `verify_inherits_area` checks one object below the area for exactly the passed rule and finds what a program with a rule of its own took out of the protection. It repairs nothing. The tests use another owner and a group in place of the mark. The same operations on an area that the service made are unmeasured.

`identity` derives container principals from loop, role and run names and stores no identifier. Names that do not fit a profile name are refused with `name-not-representable`. An entered loop has no profile: `profile_name` refuses its role with `host-unsupported`, and `Principal::for_role` derives its group mark instead.

`require_strength` refuses with `identity-strength-insufficient` unless the process holds a form that the command lists. The forms have no order: a container confines a worker and protects nothing from the owner's account.

An entry shows as a group mark in the token, computed from the owner's account and the loop's name. `entry_mark` holds the name rule, the derivation and the recognition of marks on every host, and its constant `ISSUED_FORM` alone names the form of the layer: `K1`. On Windows 11 build 26300, with an account with an elevated half, the logon of a temporary service of the measuring program took a mark of this form, and the token of the entered process carried it as an active group; that measurement tolerated missing groups. The entry service is not offered, because a measurement found administrator rights behind that logon. Without a registered form `Principal::for_role` for a loop refuses with `host-unsupported`, and so does `require_entry` (`test:unit:loop-role-is-refused-without-the-entry-service`). A token that carries a mark of any form, also one that is switched off, never passes as the owner's: `strength` refuses it unless every mark is active and has the registered form. `require_entry` asks for the active mark of one loop outside a container. In an ordinary process `strength` reports the owner and `require_entry` refuses with `identity-strength-insufficient` (`test:unit:process-without-an-entry-is-refused-by-name`).

A mark that can be named does not show that an entry service is set up or answers; a caller that depends on the service asks `require_entry_service` of `loop-home`, which refuses because the service is not offered. The mark says nothing about the unit of a process either: one that the host's management service started for an entered program carried the mark and lay outside the innermost job of that program. Unmeasured are the answers of `strength` and `require_entry` inside an entry, and how a mark appears in a restricted copy of an entered token.

`Principal::installer` is the host's installation service, computed from the service's name. On Windows 11 build 26300 it owns the root of the system drive, the Windows folder, `Program Files` and `kernel32.dll`. `owner_and_host` leaves it out, so a check of system files adds it by name. `Principal::all_containers` stands for every container at once and tells no worker from another.

### Checked descents and passed objects · `sec:clicommon:checked-descents-and-passed-objects`

`trusted::hold_trusted` descends from the drive root and judges every directory on the way, the root and the last one included, through its held handle before it opens the next name. `RefusedAt` names the directory at which it stopped. `trusted::hold_trusted_below` takes a set of its own for the drive root, so a caller can admit the host's installer to the root of the system drive and to no directory below it. The result binds only those outside the trusted set, during and after the descent; the caller's own account can still rename a directory above. A drive whose root lets ordinary accounts write is refused.

`handle::inherited_from_environment` takes the objects that a start announced with `announce_inherited`, once in each process. A value that is no plain handle number, or that names an object without inheritance, is refused before anything is taken. The results and the originals no longer pass to children. The originals stay open until the process ends, so the other side of a passed pipe sees its end only then. A value that passes proves nothing about its object: the receiver checks kind, rights and identity.

`handle::handle_rights` compares the rights of a handle with those of one `Access`, neither more nor fewer. Handles from `create_dir_with` and `create_new_with` carry more; their holder opens the object again before passing it on. `handle::adopt_dir` opens a passed directory again and keeps only the new handle, so the promises of `Dir` do not depend on the sender. A receiver that may not open the directory itself gets `ReopenRefused`. So does one whose directory was removed or marked for deletion: the host still opens it again, so `adopt_dir` asks the new handle for that state.

Measured on Windows 11 build 26300: the descent to the user profile on the system drive succeeds with `owner_and_host` and `Principal::installer` as the trusted set, and with `hold_trusted_below` the installer is needed at the drive root alone, where the rules also carried entries of other programs that grant only reading and traversal; an inherited handle keeps the rights of the parent's one; and a directory that is opened again by an empty name has a listing position of its own. The descent on a data drive with its usual rule is unmeasured.

### Publication and locks · `sec:clicommon:publication-and-locks`

`publish` renames a finished sibling by handle inside one held directory, so readers see the old or the new content and never a part. Replacing is limited to files; a directory appears only under a free name. `publish` does not replace a running program, a read-only file or a file held without shared deletion, and a directory with open files is not moved.

`replace_read_only` replaces a read-only file in one step. The staged file gets the attribute before the rename and the old file never loses it, so a complete and protected file has the final name at every moment. The result is always read-only. A running program, a file held without shared deletion and a missing right to write the attributes of the old file still prevent it. It flushes nothing: a caller that needs the write-through flushes the staged content when it writes it and calls `request_directory_flush` afterwards.

The host's own process can hold a file that was published shortly before. The host then refuses the next replacement with the code of a missing right, although the file opens for writing and for deletion. `publish` recognizes this by the host's process among the users of the file and reports `Busy`; a missing right stays a `System` error. The final file stays complete, and a later publication succeeds. Measured on Windows 11 build 26300 under load, the hold came up between once in two thousand and once in half a million replacements where it came up at all, lasted from seven seconds to almost twelve minutes and always ended by itself; under another program on the same build it lasted up to about 22 minutes. About a quarter of a million replacements can pass without one, so a run without a hold does not show that the cause is gone. `publish` gives up after less than one second per step. Which part of the host holds the file is unknown.

`repeat_while_busy` repeats a whole `publish`, `replace_read_only` or `move_between` while it ends in `Busy`, up to a wait that the caller chooses, and then reports `Busy`. It repeats no other error, so a missing right returns at once, except where the host's answer for a directory leaves it as `Busy`. A wait that is meant to outlast the hold above is longer than the 22 minutes measured; no upper limit is known. A running program at the final name uses up any wait. Meanwhile the staged file stays in place and the final file stays as it is, but neither is held: a late replacement also replaces what another process published in between, so callers that depend on an order keep their lock. The staged file is still there after a final `Busy`.

Durability on Windows is at most `Requested`: the host was asked to write through, and survival of a power loss is unmeasured. A failed request is an error.

`move_between` renames an object by handle from one held directory into another one on the same volume, never replaces a taken name and copies nothing instead. It moves only the object whose identity the caller names. The object keeps the rule of its origin, so a move makes nothing trustworthy. A caller that demands a rule gets a refusal for another rule, for an open writer and for a second name of a file. The answer of a host with two volumes is unmeasured; its test needs a second fixed NTFS volume. A durable move needs the right to write the object; `request_directory_flush` covers the entries of a directory for participants without it. `PublishError::is_unsettled` tells a failed flush after the rename, when the object already has its new name, from every refusal that left it in place.

`lock` places a shared or exclusive lock on a file of its own, never on payload files, because a Windows lock blocks readers of the locked bytes. Waiting has a limit on the awake clock and no order. The host releases the lock of an ended process without naming a time, so successors wait instead of trying once.

`FileLock::acquire` and `try_acquire` create an absent lock file. The forms `acquire_existing` and `try_acquire_existing` never create one and refuse an absent name with `NotFound` at once. `FileLock::release` reports a failed release; a drop releases without a report.

`FileLock::is_held_exclusively` and `FileLock::is_held` answer whether a lock is held without taking one, so they make no concurrent attempt at the lock fail. The first sees an exclusive holder, also on an empty file. The second also sees shared holders and refuses with `host-unsupported` on a file without content that nobody holds exclusively, because Windows 11 build 26300 does not show shared locks there. Neither answer admits anybody, and neither sees the shared holders of an `InheritableLease`.

`InheritableLease::open_existing` opens a file with a named share mode and so makes an admission that passes to a child and outlives its parent. Measured on Windows 11 build 26300, it stays in force until the last inherited handle closes, for a sole holder and for several that exclude writers together. A byte-range lock cannot carry one, because it ends with the process that took it, and one file never serves both. `InheritableLease::hold` takes a file that is open already and is refused with `host-unsupported`: the vendor documents no query for its share mode, so nothing shows that it excludes anybody.

### Processes, units and clocks · `sec:clicommon:processes-units-and-clocks`

`unit::spawn` is the only start for supervised children. The program is an absolute path to an executable image; batch files are refused. The child receives exactly the listed objects and the listed environment, so callers supply `SystemRoot` where a program needs it.

`unit::passed_environment` prepares the caller's own environment for a start: it leaves out the stop event and the announced objects in every spelling and keeps the first of names that the host takes for one. `unit::same_name` is that comparison. It uses the host's table for environment names and proves nothing about file names.

A unit is a job object from the first instruction on, permits no breakaway and ends with its last handle. Processes that a broker such as WMI starts are outside it, so an empty unit does not prove that nothing is left. A job is no security boundary.

An end is confirmed for each process and not by the job's count. The host takes a process that is ended with its job out of the job's count and list before it reports the process as ended, and until then the process holds its files and its working directory. A unit remembers every process that it sees in its list, by identifier and creation stamp. `Unit::end` forces the end and returns `true` only when each of them has ended; `is_empty` gives the same confirmation after `kill_all`, which itself returns at once. A process that the host does not let be observed counts as live. `process_ids` names all that remain, also those that have left the list. A dropped unit and a start that fails late end their processes in the same way and wait up to ten seconds, but report nothing.

Measured on Windows 11 build 26300 under load, 30 rounds each, with an interpreter and four descendants:

| End | Rounds with a live process after it | Longest time until the last one had ended |
|---|---|---|
| `TerminateJobObject`, then an empty process list | 30 | 16 ms |
| Last job handle closed, then the return of the close | 30 | 71 ms |
| A child ends a unit of its own and then itself, then an empty list of the outer unit | 19 | 50 ms |

A process that has left the list still belongs to the job by `IsProcessInJob` until it ends. Processes that end by themselves showed no such gap in a separate measurement.

The unit looks at its list during `wait` every 50 milliseconds, before a stop request, before a forced end and at each question for the end. A process that joins and leaves the list between two looks is not seen and not awaited; it can outlast the confirmation by the times above. A `wait` with a zero limit looks exactly once, and `is_empty` does so too. For a caller that polls in this way and sleeps in between, the distance of the looks is its own pause and not 50 milliseconds; a `wait` with the pause as its limit keeps them.

While processes end, the host can count more of them than it lists, for longer than a few repeated reads take. Such a look remembers the processes that are listed and confirms no end: `wait` goes on, `is_empty` is false, and `process_ids` asks again for a moment before it fails. A list that cannot be read at all is an error. It does not shorten the wait of `Unit::end` and of a drop. After the death of a supervisor nobody waits, and its successor sees only the processes that a record names.

A program from an app package, such as a Microsoft Store installation, is refused with `program-packaged`, whether the path names its app execution alias or the file in the package folder. Installing the program without a package is the way in; its file then starts like any other. Naming the alias to `cmd.exe` is not, because the program then runs outside the unit.

The reason is the host's job for each package, which holds all processes of that package. Measured on Windows 11 build 26300, without elevation, with programs from two app packages, PowerShell and `winget`:

| Start | Result |
|---|---|
| Alias or package file, no job in the attribute list; handle list and environment in any form | starts, outside the unit |
| Alias, unit in the job list, another process of the package alive | access denied (`0x5`) |
| Package file, same conditions | access denied (`0xC0070005`) |
| Alias or package file, unit in the job list, no other process of the package alive | starts in the unit; a process of the package that anyone starts later joins the unit and ends with it |
| Suspended start without the job list, then assignment to the unit, then resumption | starts in the unit; later processes of the package stay outside |
| Alias, started by a program inside the unit | starts outside the unit and survives `kill_all` |

The limits of the job, the handle list and the environment make no difference. The suspended form is not used: a supervisor that dies between creation and assignment leaves a suspended process that holds the inherited objects. A unit therefore does not contain packaged programs that its own processes start, and no option of the job prevents such a start.

Every first process is created suspended inside the unit and runs only after the host has reported that it has no package identity.

`unit::spawn_with_options` adds three choices to a start. By default it behaves as `spawn`.

- `ConsoleGroup::Caller` leaves the child in the caller's console group, where it receives Ctrl+C. It takes a `ConsoleSignalHold`, which the unit keeps until its processes have ended, so Ctrl+C does not end the waiting caller. A confined child never gets this form. A polite stop then needs the stop event, because a break would reach the caller too.
- `OwnerExit::Survive` lets the processes outlive the unit's value and the end of the owner. The start itself stays strict: the bond is taken back only after every check has passed, so a failed start leaves nothing. A named unit is refused this form, and an enclosing job that ends with its last handle still takes the processes along. Nobody ends such processes unless a caller does.
- `announce_inherited` writes the values of the inherited objects, separated by commas, to `SUPERLOOP_INHERITED_HANDLES` in the child's environment. Every start refuses an entry of that name in its record, as it does for the stop event. A child that starts others leaves both out.

`Unit::kill_first` ends the first process alone and lets its descendants run on.

Measured on Windows 11 build 26300: a Ctrl+C that is generated on a hidden console reaches the child and a grandchild exactly once, below a process that was started with a group of its own. The host withdraws the job's limit, also inside an enclosing job, and the processes live on after the last job handle has closed. Unmeasured are the key on a visible console and a chain without such a process above it.

`named_unit::open_named` finds the unit of another process by the name in its start record. The name can stand for a later unit, so the caller also names a live process of the unit from its run record, by identifier and creation stamp; without that process the answer is `MemberAbsent` and nothing has ended. `None` says only that the name does not exist in the caller's namespace. It does not say that no process is left, and from a container or another logon session it says nothing about the unit. The value lists, measures and ends the unit with the same confirmation as `Unit::end`, for the processes that it saw itself. While it is open, the unit outlives its owner; if it is the last handle, dropping it ends the unit. `in_named_unit` answers whether the calling process belongs to a named unit; its `None` has the same limit and does not mean that the caller runs in no unit. A name proves nothing against the own account, because any process of the account can take it first. The name of a unit whose processes have ended is free at once after its last handle, measured on Windows 11 build 26300. Names across logon sessions, and names asked for by a process in a container, are unmeasured.

A polite stop sets the inherited stop event. Without an event a console break reaches children that share the caller's console, and otherwise the request reports that it has no path. A descendant that is still starting misses the break and outlives the first process. Only a forced end is certain, and only `Unit::end` or `is_empty` confirms it.

`process::lower_priority`, `Priority::BelowNormal` and `host_priority` choose a class and no share. While programs of the normal class occupy every processor, a lowered process can get no processor time at all, for as long as that load lasts; a niceness of 10 on Linux keeps a share. Measured on Windows 11 build 26300 with sixteen processors, all of them occupied: the first output of a lowered program comes after 0.17 to 11.6 seconds, against at most 0.21 seconds in the normal class; beside twenty programs of the normal class that load the processors for 239 seconds, a lowered program ends only with that load. A start, an answer to a stop request and a deadline inside the lowered process therefore have no upper limit. A caller with a time limit starts the process with `Priority::Normal`, which applies also when the caller itself runs lower, and the process does not lower itself; otherwise a passed limit is a sign of load and not of a failure. No operation lifts a process that is lowered already.

`process_identity` reports `Dead` only on the host's evidence; a refused observation is `Unknown` and counts as live. Creation stamps are comparable on the recording host only.

`ParentWatch` holds the direct starter of the calling process and reports once and for all that it has ended. `descendants` names the live processes below a recorded one and leaves out what it cannot attribute, so it shows activity and never the absence of descendants. Both compare creation stamps and assume that the clock was not set back between two starts; the contract at each operation names what happens otherwise. `established_connections` counts the TCP connections of recorded processes.

`all_processes` lists every process of the host with its stamp and command line. A line that the host refuses or shows empty is `Unknown` with the reason and never an empty text. Without elevation that is the rule for services under other accounts. A process can overwrite its own line, so the line is a hint and no proof.

`system_directory`, `windows_directory` and `program_files_directory` come from the host and never from the environment. The shared data folder has no operation, because the host composes its path from `SystemDrive` of the asking process. `exit_with_code` ends the calling process with all 32 bits of a code and drops no value.

`awake_clock` leaves out sleep and carries budgets; `clock_with_sleep` includes it and carries request deadlines. Which of them counts modern standby is unmeasured. `thread_cpu_time` is the processor time of the calling thread, in the program and in the host.

### Console signals · `sec:clicommon:console-signals`

`console::hold_console_signals` keeps Ctrl+C and Ctrl+Break from ending a process that waits for a child in its console group. `console::ConsoleStop` turns both, and the closing of the console, into a stop reason; the first one stays. A process has one such value at a time, and a second is refused with `AlreadyHeld`. Without a console both refuse with `NoConsole`. The host resets the handlers of a process that leaves its console or takes another one, so a value belongs to the console it was taken on; after a change the caller drops it and takes a new one.

Taking either value switches the handling of Ctrl+C on for the rest of the process. A start in a group of its own switches it off for the child and for everything below, so without this step the last process of a chain would never receive it. The former state cannot be read and is not restored.

When the console closes, the host ends the process as soon as its handler returns. The handler of a `ConsoleStop` waits for the drop of the value, which says that the cleanup is done. The host grants a limited time, whose length is unmeasured; a cleanup of one second completed on Windows 11 build 26300. A hold does not delay the closing. Logging off and shutting down are passed on to the default and are not promised.

### Bounded runs · `sec:clicommon:bounded-runs`

`collect::collect` takes a started unit, writes its input, reads both outputs at the same time up to a limit for each stream, waits for the first process and then ends the whole unit. Output above the limit and a passed deadline are errors and discard what was read, so shortened output never comes back as complete. An exit code of failure is a result. Descendants end with the first process.

After every result and every error the unit has ended as `Unit::end` confirms it, or the error is `EndUnconfirmed`. A process outside the unit that holds a stream keeps the read or write waiting beyond that end; the operation then cancels it and answers `StreamHeldOpen` or `InputHeldOpen`. A thread that a loaded host delays beyond that wait still reads what the pipe holds and names a foreign holder only when the pipe is then not at its end. The operation serves neither runs that somebody stops from outside nor confined runs.

`collect::gather` does the same within one bound for the whole call, asks its caller for a stop, and returns a report instead of an error: how the first process ended, whether the end of the unit is confirmed, and for each stream its end and the bytes read until then. `Report::complete_code` gives the exit code only when nothing is missing, and unlike `collect` it counts input that the child did not take as missing. `Unit::close` ends a unit within a limit and lets go of it without the ten seconds that a drop can add. A stop ends the unit by force, and confined runs stay excluded.

Measured on Windows 11 build 26300: the cancellation frees a waiting read and a waiting write on the anonymous pipes of a unit, and an empty write of the child does not reach the reader. A cancellation without effect would end in `EndUnconfirmed`, and the waiting thread and its handle would remain. An empty read counts as the end of a stream only when every writer has closed it.

### Channels and confined starts · `sec:clicommon:channels-and-confined-starts`

`channel` serves one name through two named pipes, each used in one direction. A connection is handed out only after the kernel has named the same process and token for both directions. Remote clients are refused, and listed clients cannot create an instance of the name. A container carries its owner's account as user, so callers compare the container as well.

A client's user, container and groups come from the connection itself. Its process identifier, stamp and unit membership can name another process of the same user and container, because a client can pass its end on and exit. Admission rests on the container, with one profile for each run where runs must be told apart.

Any process of the owner's account outside a container can serve the same name beside the listener and receive its clients. Clients that know their server from a run record compare the process identifier and the stamp.

An interrupted sender looks like an ordinary end of input. Protocols carry a length or an end mark.

`Outgoing::try_write` hands over what the channel takes at once and refuses with `Full` when it takes nothing; it never waits. `Outgoing::peer_gone` tells a peer that closed its receiving end from one that only stopped sending. One read asks for at most half of the pipe's buffer, because a waiting read lowers the space that the host reports to the writer by its own size, as measured on Windows 11 build 26300. A peer that waits with a read of the whole buffer makes an empty channel look full.

`Peer::has_entered` tells whether a client carries a mark of the entry service in any state. It reads the connection's own token, and a client whose connections or process carry different marks is not attested. Without a registered form of the mark it refuses with `host-unsupported`, and for a server it always refuses with `peer-not-attested`. Another process of the same account can take over an open pipe end; only a container protects against that.

`confine` starts a worker under a container profile inside a unit. The caller grants each path, including the program outside system folders, and starts are refused when a grant cannot be placed or includes the right to change the rule. Confined starts and ends of one user change access lists one after another, under a lock in `.local\state\superloop` below the user's root. No grant may cover that folder.

`ConfinedUnit::end` waits for the end of each process seen, withdraws the grants and names every path whose entry may remain. Objects created below a subtree grant keep the inherited entry even after an orderly end, and a supervisor that dies first leaves the grants in place.

A profile therefore serves one run. A confined start refuses the profile of any other role with `host-unsupported`. Callers never use a run name again; no start can check that. A second worker of the same profile would reach the paths that the first left open, even if its own start does not name them. If its start does name one with the same rights and reach, it is refused without any earlier failure, for example for an output directory that the first run created below its subtree grant.

The worker gets a windowless console of its own, so a polite stop needs the stop event. Whether a container can attach to the owner's console by process identifier is unmeasured.

The host blocks connections to its loopback address in every network form, so a proxy on 127.0.0.1 is out of reach. The open form covers the internet and leaves private networks closed. The loopback exemption changes the system and is not used.

A worker that would reach its proxy through a channel is refused with `unmeasured-combination`. A confined start from inside a container is refused with `identity-strength-insufficient`.
