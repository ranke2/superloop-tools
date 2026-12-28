//! Messages between caller, service and stage, with every limit of a request.
//!
//! Each message is one UTF-8 JSON object. Unknown and repeated fields refuse.

use crate::command_line::check_environment;
use crate::entry_mark::{HelperName, LoopName};
use crate::refusal::{Refusal, Word};
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use std::fmt;

/// Protocol version of every message.
pub const VERSION: u32 = 1;
/// Largest request and stage order in bytes.
pub const MESSAGE_MAX: usize = 1 << 20;
/// Largest reply in bytes.
pub const REPLY_MAX: usize = 4096;
/// Largest number of arguments.
pub const ARGUMENTS_MAX: usize = 8192;
/// Longest path in UTF-16 units.
pub const PATH_UNITS_MAX: usize = 32_766;
/// Largest number of environment pairs.
pub const ENVIRONMENT_PAIRS_MAX: usize = 4096;
/// Largest environment in UTF-16 units over all pairs.
pub const ENVIRONMENT_UNITS_MAX: usize = 262_144;

/// Operation that a caller asks for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    /// Start a program inside a loop.
    Enter(EnterRequest),
    /// Create the private area of a loop.
    CreateArea(LoopName),
}

/// Checked request for one entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnterRequest {
    /// Loop to enter.
    pub name: LoopName,
    /// Helper within the loop.
    pub helper: Option<HelperName>,
    /// Program to start; the service passes it on unread.
    pub launch: Launch,
    /// Whether the program shares the console of the caller.
    pub console: bool,
    /// Sources of the three standard streams.
    pub streams: Streams,
}

/// Program, arguments, folder and environment of the entered process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Launch {
    /// Absolute path of an `.exe` or `.com` file.
    pub program: String,
    /// Arguments after the program.
    pub arguments: Vec<String>,
    /// Absolute working directory.
    pub directory: String,
    /// Complete environment.
    pub environment: Vec<(String, String)>,
}

/// Source of one standard stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamSource {
    /// The console of the caller.
    Console,
    /// A handle value: in a request one of the caller, in an order one of the stage.
    Handle(u32),
    /// No stream.
    Null,
}

/// Sources of the three standard streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Streams {
    /// Standard input.
    pub stdin: StreamSource,
    /// Standard output.
    pub stdout: StreamSource,
    /// Standard error.
    pub stderr: StreamSource,
}

/// Answer of the service.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reply {
    /// The program runs.
    Started,
    /// The program ended with its full 32-bit value.
    Exited {
        /// Value of the program.
        code: u32,
    },
    /// The area was created.
    Created,
    /// The area existed with the expected owner and rule.
    Exists,
    /// The operation was refused.
    Refused(WireRefusal),
}

/// Refusal as it travels; a caller shows it without interpreting the word.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireRefusal {
    /// Refusal word.
    pub word: String,
    /// Fixed sentence.
    pub detail: String,
    /// System value.
    pub os: Option<u32>,
}

impl From<Refusal> for WireRefusal {
    fn from(refusal: Refusal) -> Self {
        Self {
            word: refusal.word.as_str().to_owned(),
            detail: refusal.detail.to_owned(),
            os: refusal.os,
        }
    }
}

/// What the service hands to its attested stage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StageOrder {
    /// Program to start.
    pub launch: Launch,
    /// Process whose console the stage joins.
    pub console_of: Option<u32>,
    /// Streams, with handle values of the stage.
    pub streams: Streams,
}

/// Answer of the stage. Only words of the start group travel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageReply {
    /// The program runs.
    Started,
    /// The start failed.
    Refused {
        /// Word of the start group.
        word: Word,
        /// System value.
        os: Option<u32>,
    },
}

/// JSON value in which no object, at any depth, repeats a member.
struct Unrepeated(Value);

impl<'de> Deserialize<'de> for Unrepeated {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UnrepeatedVisitor).map(Self)
    }
}

/// Builds the value and stops at the first repeated member.
struct UnrepeatedVisitor;

impl<'de> Visitor<'de> for UnrepeatedVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without repeated members")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E: Error>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut list = Vec::new();
        while let Some(Unrepeated(item)) = items.next_element()? {
            list.push(item);
        }
        Ok(Value::Array(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut members = Map::new();
        while let Some((name, Unrepeated(value))) = entries.next_entry::<String, _>()? {
            if members.insert(name, value).is_some() {
                return Err(A::Error::custom("repeated member"));
            }
        }
        Ok(Value::Object(members))
    }
}

/// Members of one JSON object. Each is taken once, and [`Members::finish`]
/// refuses what nobody took, so an unknown member never passes unseen.
pub(crate) struct Members {
    members: Map<String, Value>,
    word: Word,
}

impl Members {
    /// Read one object of at most `maximum` bytes; every fault is `word`.
    pub(crate) fn parse(bytes: &[u8], maximum: usize, word: Word) -> Result<Self, Refusal> {
        if bytes.len() > maximum {
            return Err(word.into());
        }
        let Unrepeated(value) = serde_json::from_slice(bytes).map_err(|_| Refusal::from(word))?;
        Self::of(value, word)
    }

    /// Members of `value`, which must be an object.
    pub(crate) fn of(value: Value, word: Word) -> Result<Self, Refusal> {
        match value {
            Value::Object(members) => Ok(Self { members, word }),
            _ => Err(word.into()),
        }
    }

    /// Take the version member; a version other than [`VERSION`] is `other`.
    pub(crate) fn version(&mut self, other: Word) -> Result<(), Refusal> {
        if self.take("v")?.as_u64() == Some(u64::from(VERSION)) {
            Ok(())
        } else {
            Err(other.into())
        }
    }

    /// Take a member that must be present.
    pub(crate) fn take(&mut self, name: &str) -> Result<Value, Refusal> {
        self.members.remove(name).ok_or_else(|| self.word.into())
    }

    /// Take a text.
    pub(crate) fn text(&mut self, name: &str) -> Result<String, Refusal> {
        match self.take(name)? {
            Value::String(text) => Ok(text),
            _ => Err(self.word.into()),
        }
    }

    /// Take a list.
    pub(crate) fn list(&mut self, name: &str) -> Result<Vec<Value>, Refusal> {
        match self.take(name)? {
            Value::Array(items) => Ok(items),
            _ => Err(self.word.into()),
        }
    }

    /// Take a list of texts.
    pub(crate) fn texts(&mut self, name: &str) -> Result<Vec<String>, Refusal> {
        self.list(name)?
            .into_iter()
            .map(|item| match item {
                Value::String(text) => Ok(text),
                _ => Err(self.word.into()),
            })
            .collect()
    }

    /// Take a truth value.
    fn flag(&mut self, name: &str) -> Result<bool, Refusal> {
        self.take(name)?.as_bool().ok_or_else(|| self.word.into())
    }

    /// Take a whole number within the range of `T`.
    pub(crate) fn number<T: TryFrom<u64>>(&mut self, name: &str) -> Result<T, Refusal> {
        let value = self.take(name)?;
        self.whole(&value)
    }

    /// Take a whole number or an explicit `null`.
    pub(crate) fn number_or_null(&mut self, name: &str) -> Result<Option<u32>, Refusal> {
        match self.take(name)? {
            Value::Null => Ok(None),
            value => self.whole(&value).map(Some),
        }
    }

    fn whole<T: TryFrom<u64>>(&self, value: &Value) -> Result<T, Refusal> {
        value
            .as_u64()
            .and_then(|number| T::try_from(number).ok())
            .ok_or_else(|| self.word.into())
    }

    /// Refuse every member that was not taken.
    pub(crate) fn finish(self) -> Result<(), Refusal> {
        if self.members.is_empty() {
            Ok(())
        } else {
            Err(self.word.into())
        }
    }
}

/// Read a request and check every limit but the length of the command line,
/// which the caller and the stage check with [`crate::command_line`].
///
/// # Errors
/// Returns the word of the broken field.
pub fn parse_request(bytes: &[u8]) -> Result<Request, Refusal> {
    let mut members = message(bytes)?;
    let operation = members.text("operation")?;
    let name = LoopName::parse(&members.text("loop")?).map_err(|_| Word::LoopName)?;
    match operation.as_str() {
        "create-area" => {
            members.finish()?;
            Ok(Request::CreateArea(name))
        }
        "enter" => {
            let helper = match members.take("helper")? {
                Value::Null => None,
                Value::String(text) => {
                    Some(HelperName::parse(&text).map_err(|_| Word::HelperName)?)
                }
                _ => return Err(Word::RequestMalformed.into()),
            };
            let launch = take_launch(&mut members)?;
            let console = members.flag("console")?;
            let streams = take_streams(&mut members, console)?;
            members.finish()?;
            Ok(Request::Enter(EnterRequest {
                name,
                helper,
                launch,
                console,
                streams,
            }))
        }
        _ => Err(Word::RequestMalformed.into()),
    }
}

/// Members of a request or an order, after its size and its version.
fn message(bytes: &[u8]) -> Result<Members, Refusal> {
    if bytes.len() > MESSAGE_MAX {
        return Err(Word::RequestTooLarge.into());
    }
    let mut members = Members::parse(bytes, MESSAGE_MAX, Word::RequestMalformed)?;
    members.version(Word::ProtocolVersion)?;
    Ok(members)
}

/// Take the four parts of a launch and check the limits of each.
fn take_launch(members: &mut Members) -> Result<Launch, Refusal> {
    let program = members.text("program")?;
    if !is_drive_path(&program) || program.contains('"') || !is_program_file(&program) {
        return Err(Word::ProgramRejected.into());
    }
    let arguments = members.texts("arguments")?;
    if arguments.len() > ARGUMENTS_MAX || arguments.iter().any(|text| text.contains('\0')) {
        return Err(Word::CommandLine.into());
    }
    let directory = members.text("directory")?;
    if !is_drive_path(&directory) {
        return Err(Word::DirectoryRejected.into());
    }
    let environment = members
        .list("environment")?
        .into_iter()
        .map(|pair| {
            let Value::Array(parts) = pair else {
                return Err(Refusal::from(Word::RequestMalformed));
            };
            match <[Value; 2]>::try_from(parts) {
                Ok([Value::String(name), Value::String(value)]) => Ok((name, value)),
                _ => Err(Word::RequestMalformed.into()),
            }
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    let units: usize = environment
        .iter()
        .map(|(name, value)| name.encode_utf16().count() + value.encode_utf16().count())
        .sum();
    if environment.len() > ENVIRONMENT_PAIRS_MAX || units > ENVIRONMENT_UNITS_MAX {
        return Err(Word::EnvironmentRejected.into());
    }
    check_environment(&environment)?;
    Ok(Launch {
        program,
        arguments,
        directory,
        environment,
    })
}

/// Whether `text` starts at the root of a drive and fits one path. Relative,
/// drive-relative, network and device paths do not.
fn is_drive_path(text: &str) -> bool {
    matches!(text.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
        && !text.contains('\0')
        && text.encode_utf16().count() <= PATH_UNITS_MAX
}

/// Whether the name ends as a file that process creation starts by itself.
fn is_program_file(text: &str) -> bool {
    text.rsplit_once('.').is_some_and(|(_, extension)| {
        extension.eq_ignore_ascii_case("exe") || extension.eq_ignore_ascii_case("com")
    })
}

/// Take the three streams; `console` tells whether one may be the console.
fn take_streams(members: &mut Members, console: bool) -> Result<Streams, Refusal> {
    let mut streams = Members::of(members.take("streams")?, Word::RequestMalformed)?;
    let mut take = |name| {
        let mut stream = Members::of(streams.take(name)?, Word::RequestMalformed)?;
        let source = match stream.text("kind")?.as_str() {
            "console" if console => StreamSource::Console,
            "handle" => StreamSource::Handle(handle_value(&stream.take("value")?)?),
            "null" => StreamSource::Null,
            _ => return Err(Refusal::from(Word::RequestMalformed)),
        };
        stream.finish()?;
        Ok(source)
    };
    let taken = Streams {
        stdin: take("stdin")?,
        stdout: take("stdout")?,
        stderr: take("stderr")?,
    };
    streams.finish()?;
    Ok(taken)
}

/// Admit only values of a handle table. Pseudo handles are negative and would
/// name an object of the process that uses them, not of the one that sent them.
fn handle_value(value: &Value) -> Result<u32, Refusal> {
    value
        .as_u64()
        .and_then(|number| i32::try_from(number).ok())
        .filter(|number| *number > 0 && number % 4 == 0)
        .map(i32::cast_unsigned)
        .ok_or_else(|| Word::HandleValue.into())
}

/// Write a request.
///
/// # Errors
/// Refuses a request that [`parse_request`] would refuse.
pub fn encode_request(request: &Request) -> Result<Vec<u8>, Refusal> {
    let value = match request {
        Request::CreateArea(name) => {
            json!({"v": VERSION, "operation": "create-area", "loop": name.as_str()})
        }
        Request::Enter(enter) => json!({
            "v": VERSION,
            "operation": "enter",
            "loop": enter.name.as_str(),
            "helper": enter.helper.as_ref().map(HelperName::as_str),
            "program": enter.launch.program,
            "arguments": enter.launch.arguments,
            "directory": enter.launch.directory,
            "environment": enter.launch.environment,
            "console": enter.console,
            "streams": streams_value(&enter.streams),
        }),
    };
    let bytes = value.to_string().into_bytes();
    parse_request(&bytes)?;
    Ok(bytes)
}

fn streams_value(streams: &Streams) -> Value {
    let stream = |source| match source {
        StreamSource::Console => json!({"kind": "console"}),
        StreamSource::Handle(value) => json!({"kind": "handle", "value": value}),
        StreamSource::Null => json!({"kind": "null"}),
    };
    json!({
        "stdin": stream(streams.stdin),
        "stdout": stream(streams.stdout),
        "stderr": stream(streams.stderr),
    })
}

/// Read an answer of the service.
///
/// # Errors
/// Returns `request-malformed` or `protocol-version` for any other content.
pub fn parse_reply(bytes: &[u8]) -> Result<Reply, Refusal> {
    let mut members = Members::parse(bytes, REPLY_MAX, Word::RequestMalformed)?;
    members.version(Word::ProtocolVersion)?;
    let reply = match members.text("result")?.as_str() {
        "started" => Reply::Started,
        "exited" => Reply::Exited {
            code: members.number("code")?,
        },
        "created" => Reply::Created,
        "exists" => Reply::Exists,
        "refused" => Reply::Refused(WireRefusal {
            word: members.text("word")?,
            detail: members.text("detail")?,
            os: members.number_or_null("os")?,
        }),
        _ => return Err(Word::RequestMalformed.into()),
    };
    members.finish()?;
    Ok(reply)
}

/// Write an answer of the service.
///
/// # Errors
/// Returns `internal` when the answer exceeds [`REPLY_MAX`].
pub fn encode_reply(reply: &Reply) -> Result<Vec<u8>, Refusal> {
    let value = match reply {
        Reply::Started => json!({"v": VERSION, "result": "started"}),
        Reply::Exited { code } => json!({"v": VERSION, "result": "exited", "code": code}),
        Reply::Created => json!({"v": VERSION, "result": "created"}),
        Reply::Exists => json!({"v": VERSION, "result": "exists"}),
        Reply::Refused(refusal) => json!({
            "v": VERSION,
            "result": "refused",
            "word": refusal.word,
            "detail": refusal.detail,
            "os": refusal.os,
        }),
    };
    let bytes = value.to_string().into_bytes();
    if bytes.len() > REPLY_MAX {
        return Err(Word::Internal.into());
    }
    Ok(bytes)
}

/// Read the order of the service.
///
/// # Errors
/// Returns the word of the broken field.
pub fn parse_order(bytes: &[u8]) -> Result<StageOrder, Refusal> {
    let mut members = message(bytes)?;
    let launch = take_launch(&mut members)?;
    let console_of = members.number_or_null("console_of")?;
    if console_of == Some(0) {
        return Err(Word::RequestMalformed.into());
    }
    let streams = take_streams(&mut members, console_of.is_some())?;
    members.finish()?;
    Ok(StageOrder {
        launch,
        console_of,
        streams,
    })
}

/// Write the order for the stage.
///
/// # Errors
/// Refuses an order that [`parse_order`] would refuse.
pub fn encode_order(order: &StageOrder) -> Result<Vec<u8>, Refusal> {
    let bytes = json!({
        "v": VERSION,
        "program": order.launch.program,
        "arguments": order.launch.arguments,
        "directory": order.launch.directory,
        "environment": order.launch.environment,
        "console_of": order.console_of,
        "streams": streams_value(&order.streams),
    })
    .to_string()
    .into_bytes();
    parse_order(&bytes)?;
    Ok(bytes)
}

/// Read the answer of the stage.
///
/// # Errors
/// Returns `stage-not-attested` for everything but a start or a start word.
pub fn parse_stage_reply(bytes: &[u8]) -> Result<StageReply, Refusal> {
    let mut members = Members::parse(bytes, REPLY_MAX, Word::StageNotAttested)?;
    members.version(Word::StageNotAttested)?;
    let reply = match members.text("result")?.as_str() {
        "started" => StageReply::Started,
        "refused" => StageReply::Refused {
            word: Word::parse_start(&members.text("word")?).ok_or(Word::StageNotAttested)?,
            os: members.number_or_null("os")?,
        },
        _ => return Err(Word::StageNotAttested.into()),
    };
    members.finish()?;
    Ok(reply)
}

/// Write the answer of the stage.
///
/// # Errors
/// Returns `internal` for a word outside the start group.
pub fn encode_stage_reply(reply: &StageReply) -> Result<Vec<u8>, Refusal> {
    let value = match reply {
        StageReply::Started => json!({"v": VERSION, "result": "started"}),
        StageReply::Refused { word, os } if word.is_start() => {
            json!({"v": VERSION, "result": "refused", "word": word.as_str(), "os": os})
        }
        StageReply::Refused { .. } => return Err(Word::Internal.into()),
    };
    Ok(value.to_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = r"C:\Program Files\Example\tool.exe";

    fn sample() -> Value {
        json!({
            "v": 1,
            "operation": "enter",
            "loop": "example-loop",
            "helper": "example-helper",
            "program": PROGRAM,
            "arguments": ["--flag", "a \"b\" \u{e4}\n", ""],
            "directory": r"C:\work\example",
            "environment": [["PATH", r"C:\Windows\System32"], ["EMPTY", ""]],
            "console": true,
            "streams": {
                "stdin": {"kind": "console"},
                "stdout": {"kind": "handle", "value": 412},
                "stderr": {"kind": "null"},
            },
        })
    }

    /// Sample request with the member at `pointer` replaced.
    fn with(pointer: &str, value: Value) -> Vec<u8> {
        let mut request = sample();
        *request.pointer_mut(pointer).expect("member") = value;
        request.to_string().into_bytes()
    }

    fn word_of(bytes: &[u8]) -> Word {
        parse_request(bytes).expect_err("refusal").word
    }

    fn sample_request() -> EnterRequest {
        let bytes = sample().to_string().into_bytes();
        match parse_request(&bytes).expect("request") {
            Request::Enter(enter) => enter,
            Request::CreateArea(_) => panic!("an entry was requested"),
        }
    }

    /// ´test:unit:requests-round-trip´
    #[test]
    fn requests_round_trip() {
        let enter = sample_request();
        assert_eq!(enter.name.as_str(), "example-loop");
        assert_eq!(enter.launch.arguments[1], "a \"b\" \u{e4}\n");
        assert_eq!(enter.streams.stdout, StreamSource::Handle(412));
        let area = Request::CreateArea(LoopName::parse("example-loop").expect("loop"));
        let plain = EnterRequest {
            helper: None,
            console: false,
            streams: Streams {
                stdin: StreamSource::Null,
                stdout: StreamSource::Null,
                stderr: StreamSource::Null,
            },
            ..enter.clone()
        };
        for request in [Request::Enter(enter), Request::Enter(plain), area] {
            let bytes = encode_request(&request).expect("bytes");
            assert_eq!(parse_request(&bytes), Ok(request));
        }
    }

    /// ´test:unit:request-refuses-missing-unknown-and-repeated-members´
    #[test]
    fn request_refuses_missing_unknown_and_repeated_members() {
        let complete = sample();
        for name in complete.as_object().expect("object").keys() {
            let mut request = complete.clone();
            request.as_object_mut().expect("object").remove(name);
            let bytes = request.to_string().into_bytes();
            assert_eq!(word_of(&bytes), Word::RequestMalformed, "{name}");
        }
        for parent in ["", "/streams", "/streams/stdin"] {
            let mut request = complete.clone();
            request.pointer_mut(parent).expect("object")["extra"] = json!(1);
            let bytes = request.to_string().into_bytes();
            assert_eq!(word_of(&bytes), Word::RequestMalformed, "{parent}");
        }
        let text = complete.to_string();
        for (member, repeated) in [
            ("\"console\":true", "\"console\":true,\"console\":true"),
            ("\"value\":412", "\"value\":412,\"value\":412"),
            ("\"v\":1", "\"v\":1,\"\\u0076\":1"),
        ] {
            assert!(text.contains(member), "{member}");
            let bytes = text.replacen(member, repeated, 1).into_bytes();
            assert_eq!(word_of(&bytes), Word::RequestMalformed, "{member}");
        }
    }

    /// ´test:unit:request-refuses-other-shapes-and-versions´
    #[test]
    fn request_refuses_other_shapes_and_versions() {
        let text = sample().to_string();
        let deep = "[".repeat(100_000);
        for bytes in [
            &b""[..],
            b"null",
            b"[1,\"create-area\",\"example-loop\"]",
            b"{\"v\":1,\"operation\":\"create-area\",\"loop\":\"\xff\"}",
            b"{\"v\":1,\"operation\":\"create-area\",\"loop\":\"\\ud800\"}",
            deep.as_bytes(),
            format!("{text}{text}").as_bytes(),
            &text.as_bytes()[..text.len() - 1],
        ] {
            assert_eq!(word_of(bytes), Word::RequestMalformed);
        }
        for version in [json!(0), json!(2), json!(-1), json!(1.0), json!("1")] {
            assert_eq!(word_of(&with("/v", version)), Word::ProtocolVersion);
        }
        for (pointer, value) in [
            ("/operation", json!("remove-area")),
            ("/operation", json!("create-area")),
            ("/loop", json!(1)),
            ("/helper", json!(false)),
            ("/program", json!(null)),
            ("/arguments", json!([1])),
            ("/environment", json!({"PATH": "x"})),
            ("/environment", json!([["PATH"]])),
            ("/environment", json!([["PATH", "x", "y"]])),
            ("/environment", json!([["PATH", 1]])),
            ("/console", json!(1)),
            ("/streams", json!([])),
            ("/streams/stdin", json!("console")),
            ("/streams/stdin", json!({"kind": "pipe"})),
            ("/streams/stdin", json!({"kind": "null", "value": 4})),
            ("/streams/stdout", json!({"kind": "handle"})),
        ] {
            assert_eq!(word_of(&with(pointer, value)), Word::RequestMalformed);
        }
    }

    /// ´test:unit:request-size-limit-at-its-edge´
    #[test]
    fn request_size_limit_at_its_edge() {
        let mut bytes = sample().to_string().into_bytes();
        bytes.resize(MESSAGE_MAX, b' ');
        assert!(parse_request(&bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(word_of(&bytes), Word::RequestTooLarge);
        assert_eq!(
            parse_order(&bytes).expect_err("size").word,
            Word::RequestTooLarge
        );
    }

    /// P11: marks come from checked names only, so no request can carry a SID.
    ///
    /// ´test:unit:request-names-are-checked-and-carry-no-sid´
    #[test]
    fn request_names_are_checked_and_carry_no_sid() {
        for name in ["", "Loop", "a/b", "nul", "S-1-5-18"] {
            assert_eq!(word_of(&with("/loop", json!(name))), Word::LoopName);
            assert_eq!(word_of(&with("/helper", json!(name))), Word::HelperName);
        }
        for member in ["sid", "mark", "groups", "session", "owner"] {
            let mut request = sample();
            request[member] = json!("S-1-5-32-544");
            let bytes = request.to_string().into_bytes();
            assert_eq!(word_of(&bytes), Word::RequestMalformed, "{member}");
        }
    }

    /// P6: only values of the caller's handle table pass.
    ///
    /// ´test:unit:handle-values-at-their-edges´
    #[test]
    fn handle_values_at_their_edges() {
        let pointer = "/streams/stdout/value";
        for value in [4_u32, 8, 2_147_483_644] {
            assert!(parse_request(&with(pointer, json!(value))).is_ok());
        }
        for value in [
            json!(0),
            json!(-1),
            json!(-2),
            json!(-4),
            json!(1),
            json!(6),
            json!(2_147_483_647_u32),
            json!(2_147_483_648_u32),
            json!(4_294_967_292_u32),
            json!(4_294_967_300_u64),
            json!(u64::MAX),
            json!(4.0),
            json!("4"),
            json!(null),
        ] {
            let bytes = with(pointer, value.clone());
            assert_eq!(word_of(&bytes), Word::HandleValue, "{value}");
        }
    }

    /// ´test:unit:console-stream-requires-a-shared-console´
    #[test]
    fn console_stream_requires_a_shared_console() {
        assert_eq!(
            word_of(&with("/console", json!(false))),
            Word::RequestMalformed
        );
        let enter = sample_request();
        let mut order = StageOrder {
            launch: enter.launch,
            console_of: None,
            streams: enter.streams,
        };
        assert!(encode_order(&order).is_err());
        order.console_of = Some(0);
        assert!(encode_order(&order).is_err());
        order.console_of = Some(1234);
        assert!(encode_order(&order).is_ok());
    }

    /// P8: the program is an absolute path of a directly startable file.
    ///
    /// ´test:unit:program-and-directory-are-absolute-drive-paths´
    #[test]
    fn program_and_directory_are_absolute_drive_paths() {
        let path = |units: usize| format!("C:\\{}.exe", "\u{e4}".repeat(units - 7));
        for program in ["c:\\a.EXE", "Z:\\a.b.com", &path(PATH_UNITS_MAX)] {
            assert!(
                parse_request(&with("/program", json!(program))).is_ok(),
                "{}",
                program.len()
            );
        }
        let relative = [
            "",
            "tool.exe",
            ".\\tool.exe",
            "\\tool.exe",
            "C:tool.exe",
            "C:/tool.exe",
            "\\\\server\\share\\tool.exe",
            "\\\\?\\C:\\tool.exe",
            "\\\\.\\pipe\\tool.exe",
            "1:\\tool.exe",
            "C:\\to\0ol.exe",
            &path(PATH_UNITS_MAX + 1),
        ];
        for text in relative {
            let refused = word_of(&with("/program", json!(text)));
            assert_eq!(refused, Word::ProgramRejected);
            let refused = word_of(&with("/directory", json!(text)));
            assert_eq!(refused, Word::DirectoryRejected);
        }
        for program in [
            "C:\\tool",
            "C:\\tool.cmd",
            "C:\\tool.bat",
            "C:\\tool.exe ",
            "C:\\\"a\" b.exe",
        ] {
            let refused = word_of(&with("/program", json!(program)));
            assert_eq!(refused, Word::ProgramRejected, "{program}");
        }
        assert!(parse_request(&with("/directory", json!("C:\\"))).is_ok());
    }

    /// ´test:unit:argument-limits-at-their-edges´
    #[test]
    fn argument_limits_at_their_edges() {
        let arguments = |count: usize| with("/arguments", json!(vec!["a"; count]));
        assert!(parse_request(&arguments(0)).is_ok());
        assert!(parse_request(&arguments(ARGUMENTS_MAX)).is_ok());
        assert_eq!(word_of(&arguments(ARGUMENTS_MAX + 1)), Word::CommandLine);
        let refused = word_of(&with("/arguments", json!(["a\0b"])));
        assert_eq!(refused, Word::CommandLine);
    }

    /// P9: the environment of the program is exactly the one of the request.
    ///
    /// ´test:unit:environment-limits-at-their-edges´
    #[test]
    fn environment_limits_at_their_edges() {
        let pairs = |count: usize| {
            let pairs: Vec<_> = (0..count).map(|index| (format!("N{index}"), "")).collect();
            with("/environment", json!(pairs))
        };
        assert!(parse_request(&pairs(0)).is_ok());
        assert!(parse_request(&pairs(ENVIRONMENT_PAIRS_MAX)).is_ok());
        let refused = word_of(&pairs(ENVIRONMENT_PAIRS_MAX + 1));
        assert_eq!(refused, Word::EnvironmentRejected);
        // One character outside the basic plane counts as two units.
        let units = |count: usize| {
            let value = format!("\u{1f600}{}", "a".repeat(count - 3));
            with("/environment", json!([["N", value]]))
        };
        assert!(parse_request(&units(ENVIRONMENT_UNITS_MAX)).is_ok());
        let refused = word_of(&units(ENVIRONMENT_UNITS_MAX + 1));
        assert_eq!(refused, Word::EnvironmentRejected);
        for environment in [
            json!([["", "x"]]),
            json!([["=C:", "x"]]),
            json!([["A\0", "x"]]),
            json!([["A", "x\0"]]),
            json!([["Path", "x"], ["PATH", "y"]]),
        ] {
            let refused = word_of(&with("/environment", environment));
            assert_eq!(refused, Word::EnvironmentRejected);
        }
    }

    /// ´test:unit:encoding-refuses-what-parsing-refuses´
    #[test]
    fn encoding_refuses_what_parsing_refuses() {
        let mut enter = sample_request();
        enter.streams.stdin = StreamSource::Handle(u32::MAX);
        let refused = encode_request(&Request::Enter(enter.clone())).expect_err("handle");
        assert_eq!(refused.word, Word::HandleValue);
        enter.streams.stdin = StreamSource::Null;
        enter.launch.arguments = vec!["a".repeat(MESSAGE_MAX)];
        let refused = encode_request(&Request::Enter(enter)).expect_err("size");
        assert_eq!(refused.word, Word::RequestTooLarge);
    }

    /// ´test:unit:largest-request-still-forms-an-order´
    #[test]
    fn largest_request_still_forms_an_order() {
        let mut enter = sample_request();
        enter.name = LoopName::parse("a").expect("loop");
        enter.helper = None;
        let short = StreamSource::Handle(4);
        enter.streams = Streams {
            stdin: short,
            stdout: short,
            stderr: short,
        };
        let length = encode_request(&Request::Enter(enter.clone()))
            .expect("request")
            .len();
        enter.launch.arguments[0].push_str(&"a".repeat(MESSAGE_MAX - length));
        let request = encode_request(&Request::Enter(enter.clone())).expect("largest");
        assert_eq!(request.len(), MESSAGE_MAX);
        let long = StreamSource::Handle(2_147_483_644);
        let order = StageOrder {
            launch: enter.launch,
            console_of: Some(u32::MAX),
            streams: Streams {
                stdin: long,
                stdout: long,
                stderr: long,
            },
        };
        let bytes = encode_order(&order).expect("order");
        assert_eq!(parse_order(&bytes), Ok(order));
    }

    /// ´test:unit:order-refuses-members-of-a-request´
    #[test]
    fn order_refuses_members_of_a_request() {
        let bytes = sample().to_string().into_bytes();
        let refused = parse_order(&bytes).expect_err("request");
        assert_eq!(refused.word, Word::RequestMalformed);
    }

    /// ´test:unit:replies-round-trip-within-their-limit´
    #[test]
    fn replies_round_trip_within_their_limit() {
        let mut replies = vec![
            Reply::Started,
            Reply::Exited { code: 0 },
            Reply::Exited { code: u32::MAX },
            Reply::Created,
            Reply::Exists,
        ];
        replies.extend(
            Word::ALL
                .iter()
                .map(|word| Reply::Refused(Refusal::with_os(*word, u32::MAX).into())),
        );
        for reply in replies {
            let bytes = encode_reply(&reply).expect("bytes");
            assert_eq!(parse_reply(&bytes), Ok(reply));
        }
        let long = Reply::Refused(WireRefusal {
            word: "busy".to_owned(),
            detail: "a".repeat(REPLY_MAX),
            os: None,
        });
        assert_eq!(encode_reply(&long).expect_err("size").word, Word::Internal);
        let mut bytes = encode_reply(&Reply::Started).expect("bytes");
        bytes.resize(REPLY_MAX, b' ');
        assert_eq!(parse_reply(&bytes), Ok(Reply::Started));
        bytes.push(b' ');
        assert!(parse_reply(&bytes).is_err());
    }

    /// ´test:unit:reply-refuses-any-other-content´
    #[test]
    fn reply_refuses_any_other_content() {
        for text in [
            r#"{"v":1}"#,
            r#"{"v":1,"result":"stopped"}"#,
            r#"{"v":1,"result":"started","process":4}"#,
            r#"{"v":1,"result":"exited"}"#,
            r#"{"v":1,"result":"exited","code":-1}"#,
            r#"{"v":1,"result":"exited","code":4294967296}"#,
            r#"{"v":1,"result":"refused","word":"busy","detail":"x"}"#,
        ] {
            let refused = parse_reply(text.as_bytes()).expect_err(text);
            assert_eq!(refused.word, Word::RequestMalformed, "{text}");
        }
        let refused = parse_reply(br#"{"v":2,"result":"started"}"#).expect_err("version");
        assert_eq!(refused.word, Word::ProtocolVersion);
    }

    /// ´test:unit:stage-reply-carries-only-start-words´
    #[test]
    fn stage_reply_carries_only_start_words() {
        let started = encode_stage_reply(&StageReply::Started).expect("bytes");
        assert_eq!(parse_stage_reply(&started), Ok(StageReply::Started));
        for word in Word::ALL.iter().copied() {
            let reply = StageReply::Refused { word, os: Some(5) };
            match encode_stage_reply(&reply) {
                Ok(bytes) => {
                    assert!(word.is_start(), "{word}");
                    assert_eq!(parse_stage_reply(&bytes), Ok(reply));
                }
                Err(refused) => {
                    assert!(!word.is_start(), "{word}");
                    assert_eq!(refused.word, Word::Internal);
                }
            }
        }
        let long = format!(r#"{{"v":1,"result":"started"}}{}"#, " ".repeat(REPLY_MAX));
        for text in [
            "",
            r#"{"v":2,"result":"started"}"#,
            r#"{"v":1,"result":"exited","code":0}"#,
            r#"{"v":1,"result":"started","process":4}"#,
            r#"{"v":1,"result":"refused","word":"caller-elevated","os":null}"#,
            r#"{"v":1,"result":"refused","word":"unknown","os":null}"#,
            r#"{"v":1,"result":"refused","word":"job-failed","os":null,"detail":"x"}"#,
            &long,
        ] {
            let refused = parse_stage_reply(text.as_bytes()).expect_err("refusal");
            assert_eq!(refused.word, Word::StageNotAttested);
        }
    }
}
