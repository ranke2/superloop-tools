//! Windows sibling of the output rules in `agent_runner.py`. Everything here is pure.
//!
//! Classes, limits and field names are those of the Python program. The JSON reader
//! is stricter in cases that no vendor event uses: a lone surrogate escape, a number
//! outside the range of a 64-bit float, `NaN` and `Infinity` make a line malformed.
//! Such an answer is refused under another class name. [`plain_stderr`], which decides
//! whether text may be shown, still takes a line with any of these for JSON. It is
//! stricter than the Python program for a stream that is not UTF-8 text without NUL:
//! the Python reader also finds JSON in UTF-16, UTF-32 and raw surrogates, so such a
//! stream is never shown.

use serde::de::IgnoredAny;
use serde_json::{Map, Value, json};

/// Most bytes of a vendor's standard output that are read as an answer.
pub const OUTPUT_LIMIT: usize = 65_536;
const STDERR_TAIL_BYTES: usize = 4096;
const STDERR_FIRST_LINE_BYTES: usize = 1024;
const STARTUP_NOTICE_LIMIT: u32 = 8;

/// The last bytes of a stream, its length and the start of its first line.
#[derive(Default)]
pub struct StderrTail {
    data: Vec<u8>,
    total: usize,
    first: Vec<u8>,
    first_done: bool,
}

impl StderrTail {
    pub fn append(&mut self, chunk: &[u8]) {
        if !self.first_done {
            let end = chunk.iter().position(|byte| *byte == b'\n');
            let line = &chunk[..end.unwrap_or(chunk.len())];
            let room = STDERR_FIRST_LINE_BYTES - self.first.len();
            self.first.extend(&line[..line.len().min(room)]);
            self.first_done = end.is_some() || self.first.len() == STDERR_FIRST_LINE_BYTES;
        }
        self.total += chunk.len();
        self.data.extend(chunk);
        let excess = self.data.len().saturating_sub(STDERR_TAIL_BYTES);
        self.data.drain(..excess);
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub const fn total(&self) -> usize {
        self.total
    }

    /// Whether the tail still holds the whole stream.
    pub const fn complete(&self) -> bool {
        self.total == self.data.len()
    }

    pub fn first_line(&self) -> String {
        let text = String::from_utf8_lossy(&self.first);
        let line = text.split('\r').next().unwrap_or_default();
        let mut end = line.len().min(STDERR_FIRST_LINE_BYTES);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line[..end].to_owned()
    }

    /// The tail as text within its limit, marker for dropped bytes included.
    pub fn text(&self) -> String {
        let mut offset = 0;
        loop {
            let rest = &self.data[offset..];
            let dropped = self.total - rest.len();
            let continues = rest.first().is_some_and(|byte| byte & 0xc0 == 0x80);
            if dropped == 0 || !continues {
                let marker = if dropped == 0 {
                    String::new()
                } else {
                    format!("[stderr cut: {dropped} bytes dropped]\n")
                };
                let text = marker + &String::from_utf8_lossy(rest);
                if text.len() <= STDERR_TAIL_BYTES {
                    return text;
                }
            }
            offset += 1;
        }
    }
}

/// Split at `\n`, `\r` and `\r\n`. A final line end starts no further line.
fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = data;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let end = rest.iter().position(|byte| matches!(byte, b'\r' | b'\n'));
        let (line, tail) = rest.split_at(end.unwrap_or(rest.len()));
        let ending = if tail.starts_with(b"\r\n") {
            2
        } else {
            tail.len().min(1)
        };
        rest = &tail[ending..];
        Some(line)
    })
}

/// Whether text holds nothing but white space, by the rule of the Python program.
pub fn is_blank(text: &str) -> bool {
    text.chars()
        .all(|character| character.is_whitespace() || ('\x1c'..='\x1f').contains(&character))
}

fn kind(value: &Value) -> Option<&str> {
    value.get("type").and_then(Value::as_str)
}

/// Classify bounded bytes without keeping their content as evidence.
pub fn stream_class(data: &[u8], complete: bool) -> &'static str {
    if !complete {
        return "truncated";
    }
    if data.is_empty() {
        return "empty";
    }
    let Ok(events) = lines(data)
        .map(serde_json::from_slice)
        .collect::<Result<Vec<Value>, _>>()
    else {
        return "non-jsonl";
    };
    if !events.iter().all(Value::is_object) {
        return "jsonl-non-object";
    }
    if events.iter().any(|event| {
        kind(event) == Some("item.completed") && kind(&event["item"]) == Some("agent_message")
    }) {
        return "jsonl-agent-message";
    }
    if events.iter().filter_map(Value::as_object).any(|event| {
        event.len() == 3
            && ["verdict", "scope", "reason"]
                .iter()
                .all(|key| event.contains_key(*key))
    }) {
        return "verdict-object";
    }
    "jsonl-object"
}

/// Whether every line is UTF-8 text without NUL and none is a JSON object, array or
/// string, which could carry an answer.
fn plain_stderr(data: &[u8]) -> bool {
    lines(data).all(|line| {
        let Some(text) = str::from_utf8(line)
            .ok()
            .filter(|text| !text.contains('\0'))
        else {
            return false;
        };
        // The Python reader skips one byte order mark.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        // Skipping a value accepts lone surrogates and any number. The replaced words
        // are values that Python accepts beyond JSON.
        let text = text
            .trim_start_matches([' ', '\t'])
            .replace("-Infinity", "0")
            .replace("Infinity", "0")
            .replace("NaN", "0");
        !text.starts_with(['{', '[', '"']) || serde_json::from_str::<IgnoredAny>(&text).is_err()
    })
}

/// Tail and first line for a refusal. Only a complete plain stream is safe to show
/// after an invalid output.
pub fn refusal_stderr(status: &str, tail: &StderrTail, eof: bool, cut: bool) -> (String, String) {
    if status == "invalid-output" && (!eof || cut || !tail.complete() || !plain_stderr(&tail.data))
    {
        (String::new(), String::new())
    } else {
        (tail.text(), tail.first_line())
    }
}

/// Keep a short ASCII item identifier only, never a vendor text field.
fn observed_item_kind(value: Option<&Value>) -> &str {
    value
        .and_then(Value::as_str)
        .filter(|name| {
            (1..=48).contains(&name.len())
                && name.as_bytes()[0].is_ascii_lowercase()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
        .unwrap_or("invalid-kind")
}

/// The one final message of a turn.
#[derive(Debug, Eq, PartialEq)]
pub struct Message {
    pub text: String,
    /// The model that the vendor reported. A configured model is no observation.
    pub model: Option<String>,
}

/// State while the events of one call are read.
#[derive(Default)]
struct Reading {
    class: &'static str,
    messages: Vec<Option<Value>>,
    model: Option<String>,
    completed_turns: u32,
    failed_turns: u32,
    error_events: u32,
    startup_notices: u32,
    unexpected: Option<Value>,
}

/// Read the events of `codex exec --json`. The record names a class and counts, and
/// holds no vendor text; the message is absent when the output is no valid answer.
pub fn parse_answer(output: &[u8]) -> (Map<String, Value>, Option<Message>) {
    let mut reading = Reading::default();
    let message = reading.message(output);
    let mut record = Map::from_iter([
        ("parse_class".to_owned(), json!(reading.class)),
        ("message_count".to_owned(), json!(reading.messages.len())),
        ("completed_turns".to_owned(), json!(reading.completed_turns)),
        ("failed_turns".to_owned(), json!(reading.failed_turns)),
        ("error_events".to_owned(), json!(reading.error_events)),
        (
            "startup_notice_count".to_owned(),
            json!(reading.startup_notices),
        ),
    ]);
    if let Some(item) = reading.unexpected {
        record.insert("unexpected_item".to_owned(), item);
    }
    if let Some(message) = &message {
        record.insert("message_bytes".to_owned(), json!(message.text.len()));
    }
    (record, message)
}

impl Reading {
    fn message(&mut self, output: &[u8]) -> Option<Message> {
        let mut turn_started = false;
        for (index, line) in lines(output).enumerate() {
            self.event(line, index + 1, &mut turn_started)?;
        }
        self.class = match self.messages.len() {
            0 if output.is_empty() => "empty",
            0 => "no-message",
            _ if self.failed_turns > 0 => "failed-turn",
            1 => "non-text-message",
            _ => "multiple-messages",
        };
        if self.class != "non-text-message" {
            return None;
        }
        let Some(Some(Value::String(text))) = self.messages.first() else {
            return None;
        };
        self.class = "message";
        Some(Message {
            text: text.clone(),
            model: self.model.take(),
        })
    }

    /// Read one event. `None` ends the reading with the class that is set.
    fn event(&mut self, line: &[u8], number: usize, turn_started: &mut bool) -> Option<()> {
        self.class = "malformed-jsonl";
        let event: Value = serde_json::from_slice(line).ok()?;
        self.class = "non-object-event";
        let event = event.as_object()?;
        let event_type = event.get("type").and_then(Value::as_str);
        match event_type {
            Some("turn.completed") => self.completed_turns += 1,
            Some("turn.failed") => self.failed_turns += 1,
            Some("error") => self.error_events += 1,
            Some("response.completed") => {
                self.class = "invalid-model-metadata";
                self.observe_model(event.get("response")?.as_object()?.get("model"))?;
            }
            _ => {}
        }
        *turn_started |= matches!(
            event_type,
            Some("turn.started" | "turn.completed" | "turn.failed")
        );
        self.class = "invalid-item";
        let Some(item) = event.get("item") else {
            return Some(());
        };
        let item = item.as_object()?;
        let item_type = item.get("type").and_then(Value::as_str);
        let completed = event_type == Some("item.completed");
        if matches!(item_type, Some("agent_message" | "reasoning")) {
            *turn_started = true;
            if completed && item_type == Some("agent_message") {
                self.messages.push(item.get("text").cloned());
            }
            return Some(());
        }
        if item.is_empty() {
            return Some(());
        }
        self.class = "unexpected-item";
        if completed && item_type == Some("error") && !*turn_started {
            if self.startup_notices < STARTUP_NOTICE_LIMIT {
                self.startup_notices += 1;
                return Some(());
            }
            self.class = "startup-notice-limit";
        }
        self.unexpected = Some(json!({
            "kind": observed_item_kind(item.get("type")),
            "event": event_type
                .filter(|name| ["item.started", "item.updated", "item.completed"].contains(name))
                .unwrap_or("other"),
            "line": number,
        }));
        None
    }

    fn observe_model(&mut self, reported: Option<&Value>) -> Option<()> {
        let Some(reported) = reported.filter(|model| !model.is_null()) else {
            return Some(());
        };
        let reported = reported
            .as_str()
            .filter(|name| !is_blank(name) && name.len() <= 256)?;
        if self.model.as_deref().is_some_and(|model| model != reported) {
            return None;
        }
        self.model = Some(reported.to_owned());
        Some(())
    }
}

/// Input, cached input and output tokens of one completed turn, checked against the
/// two counters that they contain.
fn turn_tokens(event: &Value) -> Option<[u64; 3]> {
    let count = |key: &str| event["usage"][key].as_u64();
    let input = count("input_tokens")?;
    let cached = count("cached_input_tokens")?;
    let output = count("output_tokens")?;
    let consistent = cached <= input
        && count("cache_write_input_tokens")? <= input
        && count("reasoning_output_tokens")? <= output;
    consistent.then_some([input, cached, output])
}

/// The vendor's accounting, independent of the answer and of the runner's cleanup.
/// `vendor_code` is absent while the vendor program has not ended by itself.
pub fn usage_record(
    output: &[u8],
    vendor_code: Option<u32>,
    started: bool,
    interrupted: bool,
) -> Value {
    let record = |status: &str, reason: &str, turns: u32, totals: Option<[u64; 3]>| {
        json!({
            "status": status,
            "reason": reason,
            "turns": turns,
            "input_tokens": totals.map(|totals| totals[0]),
            "cached_input_tokens": totals.map(|totals| totals[1]),
            "output_tokens": totals.map(|totals| totals[2]),
        })
    };
    if !started {
        return record("not-started", "not-started", 0, None);
    }
    if output.len() > OUTPUT_LIMIT {
        return record("unknown", "stream-cut", 0, None);
    }
    let mut totals = [0_u64; 3];
    let (mut turns, mut malformed, mut failed) = (0, false, false);
    for line in lines(output) {
        let event = serde_json::from_slice::<Value>(line)
            .ok()
            .filter(Value::is_object);
        let Some(event) = event else {
            malformed = true;
            break;
        };
        failed |= matches!(kind(&event), Some("turn.failed" | "error"));
        if kind(&event) != Some("turn.completed") {
            continue;
        }
        let Some(tokens) = turn_tokens(&event) else {
            malformed = true;
            break;
        };
        for (total, value) in totals.iter_mut().zip(tokens) {
            let Some(sum) = total.checked_add(value) else {
                return record("unknown", "counter-overflow", turns, None);
            };
            *total = sum;
        }
        turns += 1;
    }
    if failed || vendor_code.is_some_and(|code| code != 0) {
        return record("unknown", "vendor-failure", turns, None);
    }
    let reason = if malformed {
        "malformed-event"
    } else if interrupted || (turns > 0 && vendor_code.is_none()) {
        "interrupted"
    } else if turns > 0 {
        "complete"
    } else {
        "missing-usage"
    };
    let status = match reason {
        "complete" => "complete",
        _ if turns > 0 => "partial",
        _ => "unknown",
    };
    record(status, reason, turns, (turns > 0).then_some(totals))
}

#[cfg(test)]
mod tests {
    use super::{
        OUTPUT_LIMIT, StderrTail, is_blank, observed_item_kind, parse_answer, refusal_stderr,
        stream_class, usage_record,
    };
    use serde_json::{Value, json};

    const MESSAGE: &str =
        r#"{"type":"item.completed","item":{"type":"agent_message","text":"answer"}}"#;
    const NOTICE: &str = r#"{"type":"item.completed","item":{"type":"error","message":"m"}}"#;
    const VERDICT: &str = r#"{"verdict":"allow","scope":"s","reason":"r"}"#;

    fn tail(chunks: &[&[u8]]) -> StderrTail {
        let mut tail = StderrTail::default();
        for chunk in chunks {
            tail.append(chunk);
        }
        tail
    }

    /// ´claim:loophome:windows-agent-streams-fall-into-the-declared-classes´
    /// ´test:unit:windows-agent-streams-have-the-shared-classes´
    #[test]
    fn windows_agent_streams_have_the_shared_classes() {
        let with_message = format!("{{}}\r\n{MESSAGE}\n");
        let with_verdict = format!("{{}}\r{VERDICT}");
        for (data, class) in [
            ("", "empty"),
            ("\n", "non-jsonl"),
            ("text", "non-jsonl"),
            ("{}\n\n{}", "non-jsonl"),
            ("{}\n[]\n", "jsonl-non-object"),
            (&with_message, "jsonl-agent-message"),
            (&with_verdict, "verdict-object"),
            (
                r#"{"verdict":1,"scope":2,"reason":3,"more":4}"#,
                "jsonl-object",
            ),
            (r#"{"type":"item.completed","item":[]}"#, "jsonl-object"),
        ] {
            assert_eq!(stream_class(data.as_bytes(), true), class, "{data:?}");
            assert_eq!(stream_class(data.as_bytes(), false), "truncated");
        }
        assert_eq!(stream_class(b"{\"a\":\"\xff\"}", true), "non-jsonl");
    }

    /// ´claim:loophome:windows-agent-answer-requires-one-text-message-and-valid-events´
    /// ´test:unit:windows-agent-answers-have-the-shared-classes´
    #[test]
    fn windows_agent_answers_have_the_shared_classes() {
        let model = |value: &str| {
            format!(r#"{{"type":"response.completed","response":{{"model":{value}}}}}"#)
        };
        let long = |count: usize| format!("\"{}\"", "m".repeat(count));
        let cases = [
            (String::new(), "empty"),
            ("{}".to_owned(), "no-message"),
            ("{\n".to_owned(), "malformed-jsonl"),
            ("1".to_owned(), "non-object-event"),
            (r#"{"item":null}"#.to_owned(), "invalid-item"),
            (r#"{"item":{}}"#.to_owned(), "no-message"),
            (
                r#"{"type":"response.completed"}"#.to_owned(),
                "invalid-model-metadata",
            ),
            (model("7"), "invalid-model-metadata"),
            (model("\" \""), "invalid-model-metadata"),
            (model(&long(257)), "invalid-model-metadata"),
            (
                format!("{}\n{}", model("\"a\""), model("\"b\"")),
                "invalid-model-metadata",
            ),
            (format!("{MESSAGE}\n{MESSAGE}"), "multiple-messages"),
            (
                format!("{MESSAGE}\n{{\"type\":\"turn.failed\"}}"),
                "failed-turn",
            ),
            (r#"{"type":"turn.failed"}"#.to_owned(), "no-message"),
            (MESSAGE.replace("\"answer\"", "7"), "non-text-message"),
            (
                MESSAGE.replace(",\"text\":\"answer\"", ""),
                "non-text-message",
            ),
            (
                r#"{"type":"item.started","item":{"type":"command_execution"}}"#.to_owned(),
                "unexpected-item",
            ),
            (
                format!("{{\"type\":\"turn.started\"}}\n{NOTICE}"),
                "unexpected-item",
            ),
        ];
        for (output, class) in cases {
            let (record, message) = parse_answer(output.as_bytes());
            assert_eq!(record["parse_class"], class, "{output}");
            assert_eq!(message, None, "{output}");
        }
        for (reported, observed) in [("null", None), (&long(256), Some("m".repeat(256)))] {
            let output = format!("{}\n{MESSAGE}\n", model(reported));
            let (record, message) = parse_answer(output.as_bytes());
            let message = message.expect("answer");
            assert_eq!((message.text.as_str(), message.model), ("answer", observed));
            assert_eq!(record["parse_class"], "message");
            assert_eq!(record["message_bytes"], 6);
        }
        let tool = r#"{"type":"item.updated","item":{"type":"Free text"}}"#;
        let (record, _) = parse_answer(format!("{{}}\n{tool}").as_bytes());
        assert_eq!(
            record["unexpected_item"],
            json!({"kind": "invalid-kind", "event": "item.updated", "line": 2})
        );
    }

    /// ´claim:loophome:windows-agent-answer-allows-eight-startup-notices-and-refuses-the-ninth´
    /// ´test:unit:windows-agent-ninth-startup-notice-refuses´
    #[test]
    fn windows_agent_ninth_startup_notice_refuses() {
        for (count, class) in [(8, "message"), (9, "startup-notice-limit")] {
            let output = format!("{}{MESSAGE}", format!("{NOTICE}\n").repeat(count));
            let (record, message) = parse_answer(output.as_bytes());
            assert_eq!(record["parse_class"], class);
            assert_eq!(record["startup_notice_count"], 8);
            assert_eq!(message.is_some(), count == 8);
        }
    }

    /// ´claim:loophome:windows-agent-item-kinds-are-short-identifiers-or-invalid-kind´
    /// ´test:unit:windows-agent-item-kinds-carry-no-free-text´
    #[test]
    fn windows_agent_item_kinds_carry_no_free_text() {
        let longest = "a".repeat(48);
        for name in ["web_search", "a1", longest.as_str()] {
            assert_eq!(observed_item_kind(Some(&json!(name))), name);
        }
        for value in [
            json!(""),
            json!("1a"),
            json!("a b"),
            json!("Ab"),
            json!("a".repeat(49)),
            json!(7),
        ] {
            assert_eq!(observed_item_kind(Some(&value)), "invalid-kind", "{value}");
        }
        assert_eq!(observed_item_kind(None), "invalid-kind");
        assert!(is_blank(" \u{b}\u{1f}\u{a0}") && !is_blank(" x "));
    }

    fn turn(input: u64, cached: u64, output: u64) -> String {
        format!(
            r#"{{"type":"turn.completed","usage":{{"input_tokens":{input},"cached_input_tokens":{cached},"cache_write_input_tokens":0,"output_tokens":{output},"reasoning_output_tokens":0}}}}"#
        )
    }

    /// ´claim:loophome:windows-agent-usage-states-why-its-counters-are-partial-or-unknown´
    /// ´test:unit:windows-agent-usage-has-the-shared-reasons´
    #[test]
    fn windows_agent_usage_has_the_shared_reasons() {
        let good = turn(5, 2, 3);
        let twice = format!("{good}\n{good}\n");
        let broken = format!("{good}\nx");
        let overflow = format!("{}\n{good}", turn(u64::MAX, 0, 0));
        let failed = format!("{good}\n{{\"type\":\"error\"}}");
        let cached = turn(1, 2, 0);
        let float = good.replace(":5,", ":5.0,");
        let cases = [
            (&good, Some(0), false, "complete", "complete", 1, Some(5)),
            (&twice, Some(0), false, "complete", "complete", 2, Some(10)),
            (&good, None, false, "partial", "interrupted", 1, Some(5)),
            (&good, Some(0), true, "partial", "interrupted", 1, Some(5)),
            (
                &broken,
                Some(0),
                false,
                "partial",
                "malformed-event",
                1,
                Some(5),
            ),
            (&good, Some(1), false, "unknown", "vendor-failure", 1, None),
            (
                &failed,
                Some(0),
                false,
                "unknown",
                "vendor-failure",
                1,
                None,
            ),
            (
                &overflow,
                Some(0),
                false,
                "unknown",
                "counter-overflow",
                1,
                None,
            ),
            (
                &cached,
                Some(0),
                false,
                "unknown",
                "malformed-event",
                0,
                None,
            ),
            (
                &float,
                Some(0),
                false,
                "unknown",
                "malformed-event",
                0,
                None,
            ),
        ];
        for (output, code, interrupted, status, reason, turns, input) in cases {
            let usage = usage_record(output.as_bytes(), code, true, interrupted);
            assert_eq!(usage["status"], status, "{output}");
            assert_eq!(usage["reason"], reason, "{output}");
            assert_eq!(usage["turns"], turns, "{output}");
            assert_eq!(usage["input_tokens"], json!(input), "{output}");
        }
        let empty = |code, started, interrupted| -> Value {
            usage_record(b"", code, started, interrupted)["reason"].clone()
        };
        assert_eq!(empty(Some(0), true, false), "missing-usage");
        assert_eq!(empty(None, true, false), "missing-usage");
        assert_eq!(empty(None, true, true), "interrupted");
        assert_eq!(empty(None, false, true), "not-started");
        for (length, reason) in [(OUTPUT_LIMIT, "complete"), (OUTPUT_LIMIT + 1, "stream-cut")] {
            let padded = good.clone() + &" ".repeat(length - good.len());
            let usage = usage_record(padded.as_bytes(), Some(0), true, false);
            assert_eq!(usage["reason"], reason);
        }
    }

    /// ´claim:loophome:windows-agent-stderr-tail-stays-in-its-byte-limits-at-whole-characters´
    /// ´test:unit:windows-agent-stderr-tail-stays-in-its-limits´
    #[test]
    fn windows_agent_stderr_tail_stays_in_its_limits() {
        let whole = tail(&[b"first\r", b"\nsecond"]);
        assert_eq!(whole.first_line(), "first");
        assert_eq!(whole.text(), "first\r\nsecond");
        assert!(whole.complete());

        let full = tail(&[&[b'a'; 4096]]);
        assert_eq!(full.text().len(), 4096);
        assert_eq!(full.first_line().len(), 1024);

        // The cut falls inside a two-byte character.
        let cut = tail(&["\u{e4}".repeat(3000).as_bytes(), b"x"]);
        let text = cut.text();
        assert!(!cut.complete());
        assert!(text.len() <= 4096 && text.len() > 4000, "{}", text.len());
        assert!(text.starts_with("[stderr cut: ") && text.ends_with("\u{e4}x"));
        assert!(!text.contains('\u{fffd}'));

        // Replacement characters are longer than the bytes that they stand for.
        assert!(tail(&[&[0xff; 4096]]).text().len() <= 4096);
        let first = tail(&[&[0xff; 1024]]).first_line();
        assert_eq!(first.len(), 1023);
    }

    /// Each of these streams would otherwise show its text next to an invalid output.
    ///
    /// ´claim:loophome:windows-agent-invalid-output-hides-stderr-that-could-carry-an-answer´
    /// ´test:unit:windows-agent-invalid-output-hides-mixed-stderr´
    #[test]
    fn windows_agent_invalid_output_hides_mixed_stderr() {
        let shown = |status, tail: &StderrTail, eof, cut| {
            let (text, first) = refusal_stderr(status, tail, eof, cut);
            assert_eq!(text.is_empty(), first.is_empty());
            !text.is_empty()
        };
        let verdict = r#"{"verdict":"allow"}"#;
        let little_endian = verdict
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let marked = [&b"\xff\xfe"[..], &little_endian].concat();
        for bytes in [
            verdict.as_bytes(),
            b"note\n[1]",
            b" \"allow\"",
            br#""\ud800""#,
            br#"{"a":NaN,"b":-Infinity,"c":1e999}"#,
            b"\xef\xbb\xbf{\"verdict\":\"allow\"}",
            &little_endian,
            &marked,
            b"\"\xed\xa0\x80\"",
        ] {
            let stream = tail(&[bytes]);
            assert!(!shown("invalid-output", &stream, true, false), "{bytes:?}");
            assert!(shown("failure", &stream, true, false), "{bytes:?}");
        }
        for text in [
            "plain words",
            "7",
            "[error] text",
            "{ open",
            "\u{feff}gr\u{fc}n",
        ] {
            let stream = tail(&[text.as_bytes()]);
            assert!(shown("invalid-output", &stream, true, false), "{text}");
            assert!(!shown("invalid-output", &stream, false, false), "{text}");
            assert!(!shown("invalid-output", &stream, true, true), "{text}");
        }
        let long = tail(&[&[b'a'; 4097]]);
        assert!(!shown("invalid-output", &long, true, false));
    }
}
