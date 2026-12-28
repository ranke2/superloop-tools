//! Console signals of the calling process.
//!
//! Two values take the signals over: [`ConsoleSignalHold`] keeps them from ending a
//! process that waits for a child in its own console group, and [`ConsoleStop`] turns them
//! into a stop request. Both share one handler of the process. Each value enters it anew,
//! and it stays after the drop; without a value it passes every event on to the default.
//! One value exists at a time.
//!
//! A handler that other code enters later is asked first and can keep an event from this
//! one.
//!
//! The host documents that `AttachConsole`, `AllocConsole` and `FreeConsole` reset the
//! handlers of the process. A value that lives through such a change is without effect from
//! then on, and nothing reports it. Drop it and take a new one after the change.
//! Measured on Windows 11 build 26300 with `FreeConsole` and `AttachConsole`: the reset
//! happens, and a value taken afterwards holds the signals. `AllocConsole` is unmeasured.
//!
//! A process that was started with a console group of its own has Ctrl+C switched off and
//! passes that on to its children. Both values switch the ordinary handling on again. This
//! lasts: after the drop the process still receives Ctrl+C, and its later children in the
//! same group start with the ordinary state. The former state cannot be read and is not
//! restored.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, GetConsoleProcessList, SetConsoleCtrlHandler,
};
use windows_sys::core::BOOL;

use super::SystemError;
use super::clock::awake_clock;
use super::ffi::check;

/// Why the console signals could not be taken over or awaited.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConsoleError {
    #[error("the process is attached to no console")]
    NoConsole,
    /// Another [`ConsoleSignalHold`] or [`ConsoleStop`] of this process is alive.
    #[error("the console signals of this process are already held")]
    AlreadyHeld,
    #[error(transparent)]
    System(#[from] SystemError),
}

/// The console event that asked the process to stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StopReason {
    /// Ctrl+C.
    Interrupt,
    /// Ctrl+Break.
    Break,
    /// The console is closing, for example by its window.
    Close,
}

/// Keeps Ctrl+C and Ctrl+Break from ending this process while the value lives. See
/// [`hold_console_signals`].
#[derive(Debug)]
pub struct ConsoleSignalHold {
    _claim: Claim,
}

/// Takes Ctrl+C, Ctrl+Break and the closing of the console as a request to stop.
///
/// The value lives until the cleanup is done, and dropping it says so. When the console
/// closes, the host ends the process as soon as the handler returns; the handler therefore
/// waits for the drop. After it the process can end at any moment, and its exit code is not
/// promised. The host grants the cleanup a limited time, whose length is not promised
/// either.
///
/// While the console closes, the host can keep its list of handlers locked. The cleanup
/// enters and removes no handler of its own.
///
/// Logging off and shutting down are not promised and have no reason. The handler passes
/// them on to the default.
///
/// Measured on Windows 11 build 26300 with a pseudo console: the closing arrives, and a
/// cleanup of one second completes. Unmeasured: the closing of a window, the length of
/// the granted time, and what logging off and shutting down deliver.
#[derive(Debug)]
pub struct ConsoleStop {
    claim: Claim,
}

/// Whether the calling process is attached to a console, visible or not.
#[must_use]
#[allow(unsafe_code)]
pub fn has_console() -> bool {
    let mut first = 0;
    // SAFETY: the buffer holds the one entry that the count names. The call returns
    // zero without a console and otherwise the number of attached processes.
    unsafe { GetConsoleProcessList(&raw mut first, 1) != 0 }
}

/// Keep Ctrl+C and Ctrl+Break from ending this process until the value is dropped.
///
/// Children in the same console group receive both events; this is the value that
/// [`super::unit::ConsoleGroup::Caller`] requires. The closing of the console is not held
/// up: the process then ends by the default, and a unit that ends with its owner ends too.
///
/// The call also switches the handling of Ctrl+C on in this process, for good; the module
/// describes this.
///
/// The value holds the signals of the console that the process has at the call. Once the
/// process leaves that console or takes another one, the value is without effect and a new
/// one is needed.
///
/// Measured on Windows 11 build 26300 on a hidden console with generated events: a waiting
/// parent that was started with a group of its own outlives Ctrl+C and reports the code of
/// its child. Unmeasured: a parent without such a start above it, keys on a visible
/// console, and programs that read the keyboard without line mode.
///
/// # Errors
/// `NoConsole`; `AlreadyHeld` while either kind of value is alive; `System` when the host
/// refuses, and then nothing is held.
pub fn hold_console_signals() -> Result<ConsoleSignalHold, ConsoleError> {
    Ok(ConsoleSignalHold {
        _claim: take_over(Holder::Hold)?,
    })
}

impl ConsoleStop {
    /// Take the console signals over as requests to stop. The call also switches the
    /// handling of Ctrl+C on in this process, for good; the module describes this.
    ///
    /// Once the process leaves its console or takes another one, the value receives no
    /// request and a new one is needed.
    ///
    /// # Errors
    /// As for [`hold_console_signals`].
    pub fn install() -> Result<Self, ConsoleError> {
        Ok(Self {
            claim: take_over(Holder::Stop(None))?,
        })
    }

    /// Wait for a request to stop. The result is `None` when `limit` passes first. The
    /// first reason stays, so later calls return it at once. The limit counts only time
    /// during which the host is awake.
    ///
    /// # Errors
    /// `System` when the clock cannot be read.
    pub fn wait(&self, limit: Duration) -> Result<Option<StopReason>, ConsoleError> {
        let signals = self.claim.signals;
        let began = awake_clock()?;
        let mut state = signals.lock();
        loop {
            if let Some(Holder::Stop(Some(reason))) = state.holder {
                return Ok(Some(reason));
            }
            let left = limit.saturating_sub(awake_clock()?.saturating_sub(began));
            if left.is_zero() {
                return Ok(None);
            }
            (state, _) = signals
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// What the living value does with the events.
#[derive(Clone, Copy, Debug)]
enum Holder {
    Hold,
    /// The first reason, once there is one.
    Stop(Option<StopReason>),
}

#[derive(Debug)]
struct State {
    holder: Option<Holder>,
    /// Number of the latest claim, by which a waiting handler knows its own.
    claims: u64,
}

/// What the handler and the living value share.
#[derive(Debug)]
struct Signals {
    state: Mutex<State>,
    changed: Condvar,
}

static SIGNALS: Signals = Signals::new();

/// The right to the events of `signals`. The drop gives it back.
#[derive(Debug)]
struct Claim {
    signals: &'static Signals,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.signals.lock().holder = None;
        self.signals.changed.notify_all();
    }
}

impl Signals {
    const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                holder: None,
                claims: 0,
            }),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(&'static self, holder: Holder) -> Result<Claim, ConsoleError> {
        let mut state = self.lock();
        if state.holder.is_some() {
            return Err(ConsoleError::AlreadyHeld);
        }
        state.holder = Some(holder);
        state.claims += 1;
        drop(state);
        Ok(Claim { signals: self })
    }

    /// Take one event. The result is false when the default handles it.
    fn take(&self, event: u32) -> bool {
        let reason = match event {
            CTRL_C_EVENT => StopReason::Interrupt,
            CTRL_BREAK_EVENT => StopReason::Break,
            CTRL_CLOSE_EVENT => StopReason::Close,
            _ => return false,
        };
        let mut state = self.lock();
        match state.holder {
            None => return false,
            Some(Holder::Hold) => return reason != StopReason::Close,
            Some(Holder::Stop(first)) => state.holder = Some(Holder::Stop(first.or(Some(reason)))),
        }
        let claim = state.claims;
        drop(state);
        self.changed.notify_all();
        if reason == StopReason::Close {
            // The host ends the process when the handler returns, so the return waits for
            // the end of the cleanup.
            self.await_release(claim);
        }
        true
    }

    fn await_release(&self, claim: u64) {
        drop(
            self.changed
                .wait_while(self.lock(), |state| {
                    state.holder.is_some() && state.claims == claim
                })
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

/// Claim the events of this process, then have the host deliver them.
///
/// The claim comes first, so that the handler holds events from its entry on. No lock is
/// held during the calls: the host can run the handler under the lock that they need.
fn take_over(holder: Holder) -> Result<Claim, ConsoleError> {
    if !has_console() {
        return Err(ConsoleError::NoConsole);
    }
    let claim = SIGNALS.claim(holder)?;
    enter_handler()?;
    switch_interrupt_on()?;
    Ok(claim)
}

/// Enter the handler exactly once, whether or not an earlier entry is left. The host drops
/// its entries when the process changes its console, and it does not tell which it has.
/// The caller holds the claim.
fn enter_handler() -> Result<(), SystemError> {
    // The removal fails when no entry is left, which is as good.
    drop(change_handler(false));
    change_handler(true)
}

/// Add one entry of the handler, or remove one.
#[allow(unsafe_code)]
fn change_handler(add: bool) -> Result<(), SystemError> {
    // SAFETY: the handler has the required signature, lives as long as the program, also
    // while a removal overtakes its run, and uses only the shared state, which any thread
    // may use.
    check("console::handler", unsafe {
        SetConsoleCtrlHandler(Some(handler), add.into())
    })
}

/// Have this process receive Ctrl+C, whatever state it was started with.
#[allow(unsafe_code)]
fn switch_interrupt_on() -> Result<(), SystemError> {
    // SAFETY: without a handler the call only changes how this process takes Ctrl+C.
    check("console::interrupt", unsafe {
        SetConsoleCtrlHandler(None, 0)
    })
}

/// The host calls this on a thread of its own for each event.
#[allow(unsafe_code)]
unsafe extern "system" fn handler(event: u32) -> BOOL {
    SIGNALS.take(event).into()
}

#[cfg(test)]
mod tests {
    use super::{
        Claim, ConsoleError, ConsoleSignalHold, ConsoleStop, Holder, SIGNALS, Signals, StopReason,
        enter_handler, has_console, hold_console_signals, switch_interrupt_on,
    };
    use crate::platform::unit::{
        ConsoleGroup, StartOptions, StartRecord, StopRequest, Stream, Unit, UnitError, Wait, spawn,
        spawn_with_options, start_on_pseudo_console, test_role,
    };
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::os::windows::io::{AsHandle as _, AsRawHandle as _, OwnedHandle};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::STATUS_CONTROL_C_EXIT;
    use windows_sys::Win32::System::Console::{
        AttachConsole, COORD, CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT,
        CTRL_SHUTDOWN_EVENT, ClosePseudoConsole, CreatePseudoConsole, FreeConsole,
        GenerateConsoleCtrlEvent, HPCON, SetConsoleCtrlHandler,
    };
    use windows_sys::core::BOOL;

    const ROLE_ENV: &str = "SUPERLOOP_CONSOLE_TEST_ROLE";
    const PATIENCE: Duration = Duration::from_secs(30);
    /// Time in which an event reaches every process of the console.
    const DELIVERY: Duration = Duration::from_millis(500);

    /// Events that [`count`] has seen, by their number.
    static SEEN: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

    /// Counts an event, keeps it from the default and returns at once.
    #[allow(unsafe_code)]
    unsafe extern "system" fn count(event: u32) -> BOOL {
        let Some(seen) = usize::try_from(event).ok().and_then(|at| SEEN.get(at)) else {
            return 0;
        };
        seen.fetch_add(1, Ordering::SeqCst);
        1
    }

    /// Enter [`count`] and leave the state of Ctrl+C as the process inherited it.
    #[allow(unsafe_code)]
    fn count_events() {
        // SAFETY: the handler lives as long as the program and uses only atomic counters.
        let entered = unsafe { SetConsoleCtrlHandler(Some(count), 1) };
        assert_ne!(entered, 0, "{}", std::io::Error::last_os_error());
    }

    fn seen(event: u32) -> u32 {
        SEEN[usize::try_from(event).expect("event")].load(Ordering::SeqCst)
    }

    fn await_event(event: u32) {
        let began = Instant::now();
        while seen(event) == 0 {
            assert!(began.elapsed() < PATIENCE, "event {event} did not arrive");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Send an event to every process of this process's console.
    #[allow(unsafe_code)]
    fn send(event: u32) {
        // SAFETY: the call takes two numbers and touches no memory of this process.
        let sent = unsafe { GenerateConsoleCtrlEvent(event, 0) };
        assert_ne!(sent, 0, "{}", std::io::Error::last_os_error());
        std::thread::sleep(DELIVERY);
    }

    #[allow(unsafe_code)]
    fn leave_console() {
        // SAFETY: the call takes nothing and only detaches this process.
        unsafe { FreeConsole() };
        assert!(!has_console());
    }

    /// Take and drop a hold, then move this process to the hidden console of a child. The
    /// child ends well once a break arrives there.
    #[allow(unsafe_code)]
    fn change_console() -> Unit {
        drop(hold_console_signals().expect("hold"));
        leave_console();
        let mut keeper = spawn(role("deaf", Stream::Pipe)).expect("start");
        read_until(keeper.stdout.as_mut().expect("pipe"), "[ready]");
        // SAFETY: the call takes a number and only attaches this process.
        let attached = unsafe { AttachConsole(keeper.process_id()) };
        assert_ne!(attached, 0, "{}", std::io::Error::last_os_error());
        keeper
    }

    /// A record that runs [`console_child_role`] of this test program.
    fn role(name: &str, output: Stream) -> StartRecord {
        StartRecord {
            stdout: output,
            ..test_role(
                concat!(module_path!(), "::console_child_role"),
                ROLE_ENV,
                name,
            )
        }
    }

    fn own_output() -> Stream {
        let output = std::io::stdout();
        Stream::Handle(output.as_handle().try_clone_to_owned().expect("output"))
    }

    fn ended(unit: &Unit) -> u32 {
        match unit.wait(Some(PATIENCE)).expect("wait") {
            Wait::Exited(code) => code,
            Wait::DeadlineReached => panic!("the child did not end"),
        }
    }

    /// Read a stream to its end, or fail when a writer stays open.
    fn read_to_end(mut stream: File) -> String {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut text = String::new();
            let read = stream.read_to_string(&mut text).map(|_| text);
            // The receiver is gone when the deadline has already failed the test.
            drop(sender.send(read));
        });
        receiver
            .recv_timeout(PATIENCE)
            .expect("every writer is closed")
            .expect("text")
    }

    /// Read until the marker line, which the test harness output can precede.
    fn read_until(stream: &mut File, marker: &str) {
        let mut text = Vec::new();
        let mut byte = [0];
        while !text.ends_with(marker.as_bytes()) {
            assert_eq!(stream.read(&mut byte).expect("read"), 1, "stream ended");
            text.push(byte[0]);
        }
    }

    /// Run a role on a hidden console of its own, so that its events reach no process of
    /// the test run. The unit gives the role a group of its own and so switches Ctrl+C off.
    fn on_hidden_console(name: &str) -> (u32, String) {
        let mut unit = spawn(role(&format!("detached:{name}"), Stream::Pipe)).expect("start");
        let output = read_to_end(unit.stdout.take().expect("pipe"));
        (ended(&unit), output)
    }

    fn assert_passes(name: &str) {
        let (code, output) = on_hidden_console(name);
        assert_eq!(code, 0, "{name}: {output}");
    }

    /// Wait for the child that shares the console, send it the events and return its code.
    fn signalled(hold: ConsoleSignalHold, name: &str, children: usize, events: &[u32]) -> u32 {
        let options = StartOptions {
            console: ConsoleGroup::Caller(hold),
            ..StartOptions::default()
        };
        let mut unit = spawn_with_options(role(name, Stream::Pipe), options).expect("start");
        let mut output = unit.stdout.take().expect("pipe");
        for _ in 0..children {
            read_until(&mut output, "[ready]");
        }
        // A break would reach this process as well.
        assert_eq!(unit.request_stop().expect("request"), StopRequest::NoPath);
        for event in events {
            send(*event);
        }
        ended(&unit)
    }

    /// Start a role on a pseudo console, close that console and return the role's output.
    #[allow(unsafe_code)]
    fn on_closing_console(name: &str) -> String {
        let (typed, _keyboard) = std::io::pipe().expect("pipe");
        let (mut screen, drawn) = std::io::pipe().expect("pipe");
        let mut console: HPCON = 0;
        // SAFETY: both pipe ends are open for the call, which duplicates them, and the
        // output location is writable.
        let created = unsafe {
            CreatePseudoConsole(
                COORD { X: 80, Y: 25 },
                typed.as_raw_handle(),
                drawn.as_raw_handle(),
                0,
                &raw mut console,
            )
        };
        assert!(created >= 0, "{created:#x}");
        drop((typed, drawn));
        // A console whose output nobody reads can hold its closing up.
        std::thread::spawn(move || std::io::copy(&mut screen, &mut std::io::sink()));

        let (reader, writer) = std::io::pipe().expect("pipe");
        let writer = OwnedHandle::from(writer);
        let process = start_on_pseudo_console(&role(name, Stream::Null), &writer, console);
        let process = process.expect("start");
        drop(writer);
        let mut output = File::from(OwnedHandle::from(reader));
        read_until(&mut output, "[ready]");
        // SAFETY: the call above created the console, and nothing else closes it.
        unsafe { ClosePseudoConsole(console) };
        let text = read_to_end(output);
        drop(process);
        text
    }

    /// Child side of the tests in this module.
    ///
    /// ´test:unit:console-child-role´
    #[test]
    #[ignore = "the other tests of this module start it as their child process"]
    #[expect(clippy::exit, reason = "the detached role passes a full exit code on")]
    fn console_child_role() {
        let Some(name) = std::env::var_os(ROLE_ENV) else {
            return;
        };
        let name = name.to_str().expect("role");
        if let Some(inner) = name.strip_prefix("detached:") {
            // Without a console of its own this process gives its child a hidden one.
            leave_console();
            let mut record = role(inner, own_output());
            // A failed assertion of the role becomes part of the output.
            record.stderr = own_output();
            let unit = spawn(record).expect("start");
            std::process::exit(ended(&unit).cast_signed());
        }
        if let Some(closing) = name.strip_prefix("closing:") {
            let output = on_closing_console(closing);
            write!(std::io::stdout(), "{output}").expect("report");
        } else if name.starts_with("close-") {
            closing_role(name);
        } else {
            signal_role(name);
        }
    }

    fn signal_role(name: &str) {
        match name {
            "without-console" => {
                leave_console();
                assert!(matches!(
                    hold_console_signals(),
                    Err(ConsoleError::NoConsole)
                ));
                assert!(matches!(
                    ConsoleStop::install(),
                    Err(ConsoleError::NoConsole)
                ));
            }
            "console-given-up" => {
                let options = StartOptions {
                    console: ConsoleGroup::Caller(hold_console_signals().expect("hold")),
                    ..StartOptions::default()
                };
                leave_console();
                let refused = spawn_with_options(role("hears", Stream::Null), options);
                assert!(
                    matches!(refused, Err(UnitError::OptionsRefused(_))),
                    "{refused:?}"
                );
                // The refused start has released the hold.
                drop(SIGNALS.claim(Holder::Hold).expect("free"));
            }
            "one-value" => {
                let hold = hold_console_signals().expect("hold");
                assert!(matches!(
                    hold_console_signals(),
                    Err(ConsoleError::AlreadyHeld)
                ));
                assert!(matches!(
                    ConsoleStop::install(),
                    Err(ConsoleError::AlreadyHeld)
                ));
                drop(hold);
                let stop = ConsoleStop::install().expect("stop");
                assert!(matches!(
                    hold_console_signals(),
                    Err(ConsoleError::AlreadyHeld)
                ));
                drop(stop);
            }
            "held" => {
                let hold = hold_console_signals().expect("hold");
                send(CTRL_C_EVENT);
                send(CTRL_BREAK_EVENT);
                drop(hold);
            }
            "released" => {
                drop(hold_console_signals().expect("hold"));
                send(CTRL_C_EVENT);
                std::thread::sleep(PATIENCE);
            }
            "never-held" => {
                switch_interrupt_on().expect("interrupt");
                send(CTRL_C_EVENT);
                std::thread::sleep(PATIENCE);
            }
            "stop" => {
                let stop = ConsoleStop::install().expect("stop");
                assert_eq!(stop.wait(Duration::ZERO).expect("wait"), None);
                send(CTRL_C_EVENT);
                let interrupt = Some(StopReason::Interrupt);
                assert_eq!(stop.wait(PATIENCE).expect("wait"), interrupt);
                send(CTRL_BREAK_EVENT);
                assert_eq!(stop.wait(Duration::ZERO).expect("wait"), interrupt);
                drop(stop);
                let stop = ConsoleStop::install().expect("stop");
                assert_eq!(stop.wait(Duration::ZERO).expect("wait"), None);
                send(CTRL_BREAK_EVENT);
                assert_eq!(stop.wait(PATIENCE).expect("wait"), Some(StopReason::Break));
            }
            other => chain_role(other),
        }
    }

    /// Roles of processes that share one console.
    fn chain_role(name: &str) {
        let mut output = std::io::stdout();
        match name {
            "chain" => {
                let hold = hold_console_signals().expect("hold");
                assert_eq!(signalled(hold, "hears-with-child", 2, &[CTRL_C_EVENT]), 0);
                // The unit has released the hold.
                drop(hold_console_signals().expect("free hold"));
            }
            "deaf-chain" => {
                // A hold that leaves Ctrl+C as this process inherited it.
                let claim = SIGNALS.claim(Holder::Hold).expect("claim");
                enter_handler().expect("handler");
                let hold = ConsoleSignalHold { _claim: claim };
                let events = [CTRL_C_EVENT, CTRL_BREAK_EVENT];
                assert_eq!(signalled(hold, "deaf", 1, &events), 0);
            }
            "hears" => {
                count_events();
                writeln!(output, "[ready]").expect("report");
                hears_once();
            }
            "hears-with-child" => {
                count_events();
                let mut child =
                    std::process::Command::new(std::env::current_exe().expect("program"))
                        .args(role("hears", Stream::Null).arguments)
                        .env(ROLE_ENV, "hears")
                        .spawn()
                        .expect("grandchild");
                writeln!(output, "[ready]").expect("report");
                hears_once();
                assert!(child.wait().expect("grandchild end").success());
            }
            "console-changed" => {
                let keeper = change_console();
                let hold = hold_console_signals().expect("hold");
                send(CTRL_BREAK_EVENT);
                assert_eq!(ended(&keeper), 0);
                drop(hold);
            }
            "console-changed-stale" => {
                let _keeper = change_console();
                // A hold that relies on the entry from before the change.
                let _claim = SIGNALS.claim(Holder::Hold).expect("claim");
                switch_interrupt_on().expect("interrupt");
                send(CTRL_BREAK_EVENT);
                std::thread::sleep(PATIENCE);
            }
            "deaf" => {
                count_events();
                writeln!(output, "[ready]").expect("report");
                // The break proves that events of this console arrive here.
                await_event(CTRL_BREAK_EVENT);
                assert_eq!(seen(CTRL_C_EVENT), 0);
            }
            unknown => panic!("unknown role {unknown}"),
        }
    }

    fn hears_once() {
        await_event(CTRL_C_EVENT);
        std::thread::sleep(DELIVERY);
        assert_eq!(seen(CTRL_C_EVENT), 1);
    }

    /// Roles on a console that closes. The cleanup takes a second.
    fn closing_role(name: &str) {
        let mut output = std::io::stdout();
        let mut report = |text: &str| writeln!(output, "{text}").expect("report");
        let cleanup = Duration::from_secs(1);
        match name {
            "close-cleanup" => {
                let stop = ConsoleStop::install().expect("stop");
                report("[ready]");
                let reason = stop.wait(PATIENCE).expect("wait");
                assert_eq!(reason, Some(StopReason::Close));
                std::thread::sleep(cleanup);
                report("[clean]");
                drop(stop);
            }
            "close-at-once" => {
                count_events();
                report("[ready]");
                await_event(CTRL_CLOSE_EVENT);
                std::thread::sleep(cleanup);
                report("[clean]");
            }
            "close-held" => {
                let _hold = hold_console_signals().expect("hold");
                report("[ready]");
                std::thread::sleep(PATIENCE / 3);
            }
            unknown => panic!("unknown role {unknown}"),
        }
        std::thread::sleep(PATIENCE / 3);
        report("[survived]");
    }

    /// Signals of their own, so that a test needs no console.
    fn signals() -> &'static Signals {
        Box::leak(Box::new(Signals::new()))
    }

    /// ´test:unit:a-hold-takes-interrupt-and-break-only´
    #[test]
    fn a_hold_takes_interrupt_and_break_only() {
        let signals = signals();
        let events = [
            (CTRL_C_EVENT, true),
            (CTRL_BREAK_EVENT, true),
            (CTRL_CLOSE_EVENT, false),
            (CTRL_LOGOFF_EVENT, false),
            (CTRL_SHUTDOWN_EVENT, false),
        ];
        let claim = signals.claim(Holder::Hold).expect("free");
        for (event, taken) in events {
            assert_eq!(signals.take(event), taken, "{event}");
        }
        drop(claim);
        for (event, _) in events {
            assert!(!signals.take(event), "{event}");
        }
    }

    /// ´test:unit:one-claim-on-the-console-signals-at-a-time´
    #[test]
    fn one_claim_on_the_console_signals_at_a_time() {
        let signals = signals();
        for first in [Holder::Hold, Holder::Stop(None)] {
            let claim = signals.claim(first).expect("free");
            for second in [Holder::Hold, Holder::Stop(None)] {
                assert!(matches!(
                    signals.claim(second),
                    Err(ConsoleError::AlreadyHeld)
                ));
            }
            drop(claim);
        }
    }

    /// ´test:unit:a-console-stop-keeps-its-first-reason´
    #[test]
    fn a_console_stop_keeps_its_first_reason() {
        let signals = signals();
        let stop = || ConsoleStop {
            claim: signals.claim(Holder::Stop(None)).expect("free"),
        };
        let first = stop();
        let limit = Duration::from_millis(50);
        assert_eq!(first.wait(limit).expect("wait"), None);
        assert!(!signals.take(CTRL_LOGOFF_EVENT));
        assert!(!signals.take(CTRL_SHUTDOWN_EVENT));
        assert_eq!(first.wait(Duration::ZERO).expect("wait"), None);
        assert!(signals.take(CTRL_BREAK_EVENT));
        assert!(signals.take(CTRL_C_EVENT));
        let reason = first.wait(Duration::ZERO).expect("wait");
        assert_eq!(reason, Some(StopReason::Break));
        drop(first);
        assert_eq!(stop().wait(Duration::ZERO).expect("wait"), None);
    }

    /// The next value must not keep the handler of the former one waiting.
    ///
    /// ´test:unit:a-closing-console-waits-for-the-drop´
    #[test]
    fn a_closing_console_waits_for_the_drop() {
        let signals = signals();
        let stop = ConsoleStop {
            claim: signals.claim(Holder::Stop(None)).expect("free"),
        };
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || sender.send(signals.take(CTRL_CLOSE_EVENT)));
        let reason = stop.wait(PATIENCE).expect("wait");
        assert_eq!(reason, Some(StopReason::Close));
        assert!(receiver.recv_timeout(Duration::from_millis(200)).is_err());
        drop(stop);
        let next: Claim = signals.claim(Holder::Stop(None)).expect("free");
        assert!(receiver.recv_timeout(PATIENCE).expect("return"));
        drop(next);
    }

    /// ´test:unit:console-signals-need-a-console´
    #[test]
    fn console_signals_need_a_console() {
        assert_passes("without-console");
        assert_passes("console-given-up");
    }

    /// ´test:unit:a-process-has-one-value-for-its-console-signals´
    #[test]
    fn a_process_has_one_value_for_its_console_signals() {
        assert_passes("one-value");
    }

    /// The same event ends a process that never held the signals or has let them go.
    ///
    /// ´test:unit:a-held-process-outlives-interrupt-and-break´
    #[test]
    fn a_held_process_outlives_interrupt_and_break() {
        assert_passes("held");
        for name in ["released", "never-held"] {
            let (code, output) = on_hidden_console(name);
            assert_eq!(code, STATUS_CONTROL_C_EXIT.cast_unsigned(), "{output}");
        }
    }

    /// The host drops the handler with the console. A hold that does not enter it anew
    /// leaves the process to the default.
    ///
    /// ´test:unit:a-hold-after-a-console-change-takes-effect´
    #[test]
    fn a_hold_after_a_console_change_takes_effect() {
        assert_passes("console-changed");
        let (code, output) = on_hidden_console("console-changed-stale");
        assert_eq!(code, STATUS_CONTROL_C_EXIT.cast_unsigned(), "{output}");
    }

    /// ´test:unit:console-events-become-stop-reasons´
    #[test]
    fn console_events_become_stop_reasons() {
        assert_passes("stop");
    }

    /// The first process of the chain has a group of its own and so starts without Ctrl+C.
    /// Unless the hold switches it on, the last process stays deaf.
    ///
    /// ´test:unit:an-interrupt-reaches-the-end-of-a-chain-once´
    #[test]
    fn an_interrupt_reaches_the_end_of_a_chain_once() {
        assert_passes("chain");
        assert_passes("deaf-chain");
    }

    /// A handler that returns at once loses the cleanup, and a hold does not hold the
    /// closing up.
    ///
    /// ´test:unit:a-closing-console-leaves-time-for-the-cleanup´
    #[test]
    fn a_closing_console_leaves_time_for_the_cleanup() {
        for (name, cleaned) in [
            ("close-cleanup", true),
            ("close-at-once", false),
            ("close-held", false),
        ] {
            let (code, output) = on_hidden_console(&format!("closing:{name}"));
            assert_eq!(code, 0, "{name}: {output}");
            assert_eq!(output.contains("[clean]"), cleaned, "{name}: {output}");
            assert!(!output.contains("[survived]"), "{name}: {output}");
        }
    }
}
