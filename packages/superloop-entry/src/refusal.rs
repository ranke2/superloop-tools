//! Refusal words and the one error type of the package.

use std::fmt;
use std::io::{self, Write};

/// Define every word once with its text, exit status, group and fixed sentence.
macro_rules! words {
    ($($variant:ident $text:literal $status:literal $start:literal $detail:literal;)*) => {
        /// Stable word that names why an operation was refused or failed.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Word {
            $(#[doc = $detail] $variant,)*
        }

        impl Word {
            /// Every word, in the order of its definition.
            pub const ALL: &[Self] = &[$(Self::$variant),*];

            /// Text of the word in messages and on the wire.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text,)* }
            }

            /// Exit status: 2 for a refusal, 1 for a failure while running.
            #[must_use]
            pub const fn status(self) -> u8 {
                match self { $(Self::$variant => $status,)* }
            }

            /// Fixed sentence without paths, names or identifiers.
            #[must_use]
            pub const fn detail(self) -> &'static str {
                match self { $(Self::$variant => $detail,)* }
            }

            /// Whether the stage may report this word.
            #[must_use]
            pub const fn is_start(self) -> bool {
                match self { $(Self::$variant => $start,)* }
            }
        }
    };
}

words! {
    // Request
    RequestMalformed "request-malformed" 2 false "the request does not follow the protocol";
    RequestTooLarge "request-too-large" 2 false "the request exceeds the message limit";
    RequestTimeout "request-timeout" 2 false "no complete request arrived in time";
    ProtocolVersion "protocol-version" 2 false "the protocol version is not the one of the service";
    LoopName "loop-name" 2 false "the loop name is outside the name rule";
    HelperName "helper-name" 2 false "the helper name is outside the name rule";
    ProgramRejected "program-rejected" 2 false "the program must be an absolute path of an .exe or .com file; name cmd.exe /c for a batch file";
    CommandLine "command-line" 2 false "the arguments exceed the command line limits";
    DirectoryRejected "directory-rejected" 2 false "the working directory must be an absolute drive path";
    EnvironmentRejected "environment-rejected" 2 false "the environment exceeds its limits or repeats a name";
    HandleValue "handle-value" 2 false "a stream names no usable handle value";
    // Caller
    CallerNotAttested "caller-not-attested" 2 false "the caller could not be attested";
    CallerNotOwner "caller-not-owner" 2 false "the caller is not an enrolled owner";
    CallerIntegrity "caller-integrity" 2 false "the caller does not run at medium integrity";
    CallerContained "caller-contained" 2 false "the caller runs in an app container";
    CallerRestricted "caller-restricted" 2 false "the caller runs under a restriction";
    CallerElevated "caller-elevated" 2 false "the caller is elevated; enter from an ordinary window";
    CallerEntered "caller-entered" 2 false "the caller already carries an entry mark";
    CallerSession "caller-session" 2 false "the caller has no interactive session";
    CallerLogonType "caller-logon-type" 2 false "the caller comes from a logon that is not interactive";
    CallerProcessMismatch "caller-process-mismatch" 2 false "the process and the pipe do not carry the same identity";
    // Area
    AreaAbsent "area-absent" 2 false "the private area does not exist; create it first";
    AreaMismatch "area-mismatch" 2 false "the private area does not carry its expected owner and rule";
    AreaCreateFailed "area-create-failed" 2 false "the private area could not be created";
    AreaLimit "area-limit" 2 false "the owner has the largest admitted number of loops";
    // Token
    LogonFailed "logon-failed" 2 false "the logon without password failed";
    MarkRefused "mark-refused" 2 false "the host did not accept the group mark";
    TokenMirrorFailed "token-mirror-failed" 2 false "the token could not be adjusted to the caller";
    TokenPostcondition "token-postcondition" 2 false "the finished token breaks a required condition";
    // Start
    StageStartFailed "stage-start-failed" 2 true "the stage could not be started";
    StageTimeout "stage-timeout" 2 true "the stage did not answer in time";
    StageNotAttested "stage-not-attested" 2 true "the stage could not be attested";
    HandleDuplicateFailed "handle-duplicate-failed" 2 true "a stream could not be handed over";
    ConsoleAttachFailed "console-attach-failed" 2 true "the console of the caller could not be attached; redirect the streams";
    ProgramStartFailed "program-start-failed" 2 true "the program could not be started";
    ProgramPackaged "program-packaged" 2 true "the program comes from an app package, such as a Microsoft Store installation, and cannot belong to the kill unit; install it without a package and name that file";
    DirectoryUnavailable "directory-unavailable" 2 true "the working directory is not available inside the entry";
    JobFailed "job-failed" 2 true "the kill unit could not be set up";
    // Operation
    Busy "busy" 2 false "the limit of concurrent entries is reached";
    ServiceStopping "service-stopping" 2 false "the service is stopping";
    Internal "internal" 2 false "an internal operation failed";
    // Caller side
    HostUnsupported "host-unsupported" 2 false "the command requires a Windows host";
    IdentityStrength "identity-strength-insufficient" 2 false "the command requires a stronger entry";
    NameNotRepresentable "name-not-representable" 2 false "a value is not representable as Unicode text";
    ServerNotAttested "server-not-attested" 2 false "the pipe does not belong to the entry service";
    ServiceLost "service-lost" 1 false "the connection to the service ended before the program did";
    ServiceTimeout "service-timeout" 1 false "the service did not answer in time";
    HostBuildUnchecked "host-build-unchecked" 2 false "no exposure check passed on this Windows build and revision with the installed program";
    Usage "usage" 2 false "the arguments do not form a command";
    OutputFailed "output-failed" 1 false "the result could not be written";
    PipeFailed "pipe-failed" 2 false "the pipe operation failed";
    PipeOccupied "pipe-occupied" 2 false "the pipe name is already in use";
    // Lock strength
    LockBusy "lock-busy" 2 false "another entry holds the gate of this loop";
    LockOpenFailed "lock-open-failed" 2 false "the private area could not be opened";
    LockCloseFailed "lock-close-failed" 1 false "the private area could not be closed completely";
    // Trees and folders
    PathRedirected "path-redirected" 2 false "a path component is a redirection";
    AreaReadFailed "area-read-failed" 1 false "the area could not be read completely";
    TreeRemoveFailed "tree-remove-failed" 1 false "a tree could not be removed completely";
    // Setup
    NotElevated "setup-not-elevated" 2 false "the command requires administrator rights";
    VolumeUnsupported "volume-unsupported" 2 false "the area requires a local NTFS volume";
    OwnerNotLocal "owner-not-local" 2 false "the owner is not a local user account";
    ServiceForeign "service-foreign" 2 false "a service of this name belongs to another program";
    ProgramFolderMismatch "program-folder-mismatch" 2 false "the program folder does not carry its expected owner and rule";
    CopyMismatch "copy-mismatch" 2 false "the program file does not have the expected content";
    ProgramNotAlone "program-not-alone" 2 false "the folder of the program file holds other items; put the file alone into a new empty folder";
    ConfigurationFailed "configuration-failed" 2 false "the configuration could not be read or written";
    DataFolderOccupied "data-folder-occupied" 2 false "the data folder exists with another owner or rule";
    ServiceCreateFailed "service-create-failed" 2 false "the service could not be created";
    ServiceStartFailed "service-start-failed" 2 false "the service did not start";
    ServiceRemoveFailed "service-remove-failed" 2 false "the service could not be stopped or removed";
    ConfirmationMismatch "confirmation-mismatch" 2 false "the confirmed number of loops is not the number found";
    // Measurement
    ElevatedAsOther "elevated-as-other-account" 2 false "the elevated helper runs under another account";
    MeasurementStopped "measurement-stopped" 1 false "the measurement stopped at a required answer";
    ContainerRemoveFailed "container-remove-failed" 1 false "the app container profile could not be removed";
    ReportFailed "report-failed" 1 false "the report could not be written";
}

impl Word {
    /// Read a word that the stage reports. Every word of another group is `None`.
    #[must_use]
    pub fn parse_start(text: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|word| word.is_start() && word.as_str() == text)
    }
}

impl fmt::Display for Word {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Named refusal with a fixed sentence and the system error behind it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{word}: {detail}")]
pub struct Refusal {
    /// Stable word.
    pub word: Word,
    /// Fixed sentence without paths, names or identifiers.
    pub detail: &'static str,
    /// Windows error or NTSTATUS value.
    pub os: Option<u32>,
}

impl From<Word> for Refusal {
    fn from(word: Word) -> Self {
        Self {
            word,
            detail: word.detail(),
            os: None,
        }
    }
}

impl Refusal {
    /// Refusal with a sentence that is more exact than the one of its word.
    #[must_use]
    pub const fn with_detail(word: Word, detail: &'static str) -> Self {
        Self {
            word,
            detail,
            os: None,
        }
    }

    /// Refusal that carries the system value `code`.
    #[must_use]
    pub const fn with_os(word: Word, code: u32) -> Self {
        Self {
            word,
            detail: word.detail(),
            os: Some(code),
        }
    }

    /// Write the refusal as one line, or as one JSON record.
    ///
    /// # Errors
    /// Returns the error of the writer.
    pub fn write_to(&self, program: &str, json: bool, out: &mut dyn Write) -> io::Result<()> {
        if json {
            let record = serde_json::json!({
                "result": "refused",
                "word": self.word.as_str(),
                "detail": self.detail,
                "os": self.os,
            });
            return writeln!(out, "{record}");
        }
        match self.os {
            Some(code) => writeln!(out, "{program}: {self} (system value {code:#x})"),
            None => writeln!(out, "{program}: {self}"),
        }
    }
}

/// Refuse a host without Windows tokens, with status 2.
#[cfg(not(windows))]
pub fn refuse_host(program: &str) -> std::process::ExitCode {
    let word = Word::HostUnsupported;
    // The status carries the refusal when the error stream is closed.
    let _written = writeln!(io::stderr(), "{word}: {program} requires a Windows host");
    std::process::ExitCode::from(word.status())
}

#[cfg(test)]
mod tests {
    use super::{Refusal, Word};
    use std::collections::BTreeSet;

    /// ´test:unit:refusal-words-are-distinct´
    #[test]
    fn refusal_words_are_distinct() {
        let texts: BTreeSet<_> = Word::ALL.iter().map(|word| word.as_str()).collect();
        assert_eq!(texts.len(), Word::ALL.len());
        assert!(Word::ALL.iter().all(|word| matches!(word.status(), 1 | 2)));
    }

    /// ´test:unit:stage-reports-only-words-of-the-start-group´
    #[test]
    fn stage_reports_only_words_of_the_start_group() {
        assert_eq!(
            Word::parse_start("program-start-failed"),
            Some(Word::ProgramStartFailed)
        );
        assert_eq!(Word::parse_start("caller-elevated"), None);
        assert_eq!(Word::parse_start("unknown"), None);
    }

    /// ´test:unit:refusal-is-one-line-or-one-record´
    #[test]
    fn refusal_is_one_line_or_one_record() {
        let refusal = Refusal::with_os(Word::Busy, 5);
        let mut line = Vec::new();
        refusal
            .write_to("example", false, &mut line)
            .expect("memory");
        assert_eq!(
            String::from_utf8(line).expect("text"),
            "example: busy: the limit of concurrent entries is reached (system value 0x5)\n"
        );
        let mut record = Vec::new();
        refusal
            .write_to("example", true, &mut record)
            .expect("memory");
        let value: serde_json::Value = serde_json::from_slice(&record).expect("record");
        assert_eq!(value["word"], "busy");
        assert_eq!(value["os"], 5);
    }
}
