//! The part of the credential authority that both platforms share: token and sign-in
//! checks, worker encodings, and the order of a renewal under the caller's lock.
//!
//! The platform module above supplies the file stamp, the owner file, the token
//! request and the publication.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::{FileStamp, publish_owner, read_source, refresh_request_bound};
use crate::error::LaneError;

pub const AUTH_ENDPOINT: &str = "https://auth.openai.com/oauth/token";
pub(super) const CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub(super) const REFRESH_AHEAD: Duration = Duration::from_secs(10 * 60);
pub(super) const MAX_AUTH_BYTES: u64 = 65_536;

pub(super) fn failure(kind: &'static str, detail: impl Into<String>) -> LaneError {
    if kind.starts_with("pool-") {
        LaneError::operation(kind, detail.into())
    } else {
        LaneError::input(kind, detail.into())
    }
}

pub fn sign_in_dir(owner_home: &Path, loop_name: &str) -> PathBuf {
    owner_home
        .join(".config/loops")
        .join(loop_name)
        .join("lanes/codex")
}

/// Longest time in seconds that the token client may take without a caller's deadline.
pub(super) const REQUEST_SECONDS: u64 = 20;
/// Largest token response in bytes.
pub(super) const MAX_RESPONSE_BYTES: usize = 65_536;

/// Arguments of the token client. The request body, and with it the secret, arrives on
/// its standard input only.
pub(super) fn client_arguments(endpoint: &str, deadline: Option<Instant>) -> [String; 14] {
    let max_time = deadline.map_or(REQUEST_SECONDS, |deadline| {
        deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .saturating_add(1)
            .clamp(1, REQUEST_SECONDS)
    });
    [
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--max-time",
        &max_time.to_string(),
        "--max-filesize",
        &MAX_RESPONSE_BYTES.to_string(),
        "--noproxy",
        "*",
        "--header",
        "Content-Type: application/json",
        "--data-binary",
        "@-",
        endpoint,
    ]
    .map(str::to_owned)
}

pub(super) fn now_seconds() -> Result<u64, LaneError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| failure("credential-clock", error.to_string()))
}

fn decode_base64url(source: &str) -> Result<Vec<u8>, LaneError> {
    if source.len() % 4 == 1 {
        return Err(failure(
            "credential-token",
            "token has invalid base64url length",
        ));
    }
    let mut result = Vec::with_capacity(source.len() * 3 / 4);
    let mut value = 0_u32;
    let mut bits = 0_u8;
    for byte in source.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => {
                return Err(failure(
                    "credential-token",
                    "access token has invalid encoding",
                ));
            }
        };
        value = (value << 6) | digit;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            result.push(
                u8::try_from(value >> bits).map_err(|_| {
                    failure("credential-token", "access token has invalid encoding")
                })?,
            );
            value &= (1 << bits) - 1;
        }
    }
    if value != 0 {
        return Err(failure(
            "credential-token",
            "token has non-zero unused base64url bits",
        ));
    }
    Ok(result)
}

fn jwt_claims(token: &str) -> Result<Value, LaneError> {
    let parts = token.split('.').collect::<Vec<_>>();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(failure("credential-token", "token has invalid JWT shape"));
    }
    let payload = parts[1];
    if payload.len() > 16_384 {
        return Err(failure(
            "credential-token",
            "access token claims exceed limit",
        ));
    }
    let claims: Value = serde_json::from_slice(&decode_base64url(payload)?)
        .map_err(|_| failure("credential-token", "access token claims are invalid"))?;
    if !claims.is_object() {
        return Err(failure(
            "credential-token",
            "token claims are not an object",
        ));
    }
    Ok(claims)
}

fn expiry(access: &str) -> Result<u64, LaneError> {
    let claims = jwt_claims(access)?;
    let expires = claims["exp"]
        .as_u64()
        .ok_or_else(|| failure("credential-token", "access token expiry is absent"))?;
    if expires < REFRESH_AHEAD.as_secs() {
        return Err(failure(
            "credential-token",
            "access token expiry precedes refresh lead",
        ));
    }
    Ok(expires)
}

#[cfg(unix)]
pub fn refresh_due_for_access(access: &str, now: u64) -> Result<bool, LaneError> {
    expiry(access).map(|expires_at| expires_at <= now.saturating_add(REFRESH_AHEAD.as_secs()))
}

fn valid_id_claims(claims: &Value) -> bool {
    let optional_string = |object: &Value, key: &str| {
        object
            .get(key)
            .is_none_or(|value| value.is_null() || value.is_string())
    };
    if !optional_string(claims, "email") {
        return false;
    }
    if let Some(profile) = claims.get("https://api.openai.com/profile")
        && !profile.is_null()
        && (!profile.is_object() || !optional_string(profile, "email"))
    {
        return false;
    }
    if let Some(auth) = claims.get("https://api.openai.com/auth") {
        if auth.is_null() {
            return true;
        }
        if !auth.is_object() {
            return false;
        }
        for key in [
            "chatgpt_plan_type",
            "chatgpt_user_id",
            "user_id",
            "chatgpt_account_id",
        ] {
            if !optional_string(auth, key) {
                return false;
            }
        }
        if auth
            .get("chatgpt_account_is_fedramp")
            .is_some_and(|value| !value.is_boolean())
        {
            return false;
        }
    }
    true
}

fn valid_timestamp(stamp: &str) -> bool {
    let bytes = stamp.as_bytes();
    if bytes.len() < 20 || bytes.len() > 40 {
        return false;
    }
    for index in [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !bytes[index].is_ascii_digit() {
            return false;
        }
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    let number = |start: usize, end: usize| stamp[start..end].parse::<u32>().unwrap_or_default();
    let year = number(0, 4);
    let month = number(5, 7);
    let day = number(8, 10);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if year == 0
        || day == 0
        || day > days
        || number(11, 13) > 23
        || number(14, 16) > 59
        || number(17, 19) > 59
    {
        return false;
    }
    let mut suffix = &stamp[19..];
    if let Some(fraction) = suffix.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return false;
        }
        suffix = &fraction[digits..];
    }
    suffix == "Z"
        || (suffix.len() == 6
            && matches!(suffix.as_bytes()[0], b'+' | b'-')
            && suffix.as_bytes()[3] == b':'
            && suffix.as_bytes()[1..3].iter().all(u8::is_ascii_digit)
            && suffix.as_bytes()[4..6].iter().all(u8::is_ascii_digit)
            && suffix[1..3].parse::<u32>().is_ok_and(|hour| hour <= 23)
            && suffix[4..6].parse::<u32>().is_ok_and(|minute| minute <= 59))
}

#[derive(Clone)]
pub struct Source {
    pub(super) document: Value,
    pub(super) expires_at: u64,
    pub(super) stamp: Option<FileStamp>,
}

impl Source {
    pub(super) fn parse(document: Value) -> Result<Self, LaneError> {
        let tokens = &document["tokens"];
        if document["auth_mode"] != "chatgpt" && !document["auth_mode"].is_null() {
            return Err(failure("credential-sign-in", "sign-in is not ChatGPT auth"));
        }
        for field in ["id_token", "access_token", "refresh_token", "account_id"] {
            if tokens[field].as_str().is_none_or(str::is_empty) {
                return Err(failure(
                    "credential-sign-in",
                    format!("sign-in is missing {field}"),
                ));
            }
        }
        if !document["last_refresh"]
            .as_str()
            .is_some_and(valid_timestamp)
        {
            return Err(failure(
                "credential-sign-in",
                "sign-in last_refresh is not a date",
            ));
        }
        let id_claims = jwt_claims(tokens["id_token"].as_str().unwrap_or_default())
            .map_err(|_| failure("credential-sign-in", "sign-in id_token is malformed"))?;
        if !valid_id_claims(&id_claims) {
            return Err(failure(
                "credential-sign-in",
                "sign-in id_token claims have invalid types",
            ));
        }
        let expires_at = expiry(tokens["access_token"].as_str().unwrap_or_default())?;
        Ok(Self {
            document,
            expires_at,
            stamp: None,
        })
    }

    pub(super) fn worker_file(&self) -> Vec<u8> {
        let tokens = &self.document["tokens"];
        let worker = json!({
            "auth_mode": "chatgptAuthTokens",
            "OPENAI_API_KEY": null,
            "tokens": {
                "id_token": tokens["id_token"],
                "access_token": tokens["access_token"],
                "refresh_token": "",
                "account_id": tokens["account_id"]
            },
            "last_refresh": self.document["last_refresh"]
        });
        let mut bytes = worker.to_string().into_bytes();
        bytes.push(b'\n');
        bytes
    }

    /// The request that trades the renewing secret for new tokens.
    pub(super) fn refresh_body(&self) -> Vec<u8> {
        json!({
            "client_id": CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": self.document["tokens"]["refresh_token"]
        })
        .to_string()
        .into_bytes()
    }

    /// The source with the tokens of an endpoint's response. The renewal instant is
    /// read once the response has its form.
    pub(super) fn renewed(
        &self,
        response: &[u8],
        instant: impl FnOnce() -> Result<String, LaneError>,
    ) -> Result<Self, LaneError> {
        let response: Value = serde_json::from_slice(response)
            .map_err(|_| failure("credential-refresh", "token endpoint response is invalid"))?;
        let mut next = self.document.clone();
        for field in ["id_token", "access_token", "refresh_token"] {
            if let Some(value) = response[field].as_str() {
                next["tokens"][field] = json!(value);
            }
        }
        next["last_refresh"] = json!(instant()?);
        Self::parse(next)
    }

    pub(super) const fn needs_refresh(&self, now: u64) -> bool {
        self.expires_at <= now.saturating_add(REFRESH_AHEAD.as_secs())
    }

    pub(super) const fn refresh_due_unix(&self) -> u64 {
        self.expires_at - REFRESH_AHEAD.as_secs()
    }
}

/// Owner-only authority operations; worker file encodings do not enter this protocol.
/// A provider may return refreshed authority or let its owner-side program replace
/// the source itself. The latter is adopted by the read after refresh.
pub(super) trait OwnerProvider {
    type Snapshot;
    type Identity: Copy + Eq;

    fn read(&self) -> Result<Self::Snapshot, LaneError>;
    fn due(&self, source: &Self::Snapshot, now: u64) -> bool;
    fn identity(&self, source: &Self::Snapshot) -> Result<Self::Identity, LaneError>;
    /// Some stages authority for conditional publication; None means an owner
    /// program owns publication and the helper must only reread its source.
    fn refresh(&self, source: &Self::Snapshot) -> Result<Option<Self::Snapshot>, LaneError>;
    fn publish(&self, next: &Self::Snapshot, expected: Self::Identity) -> Result<bool, LaneError>;
}

struct CodexOwnerProvider<'a> {
    owner_home: &'a Path,
    loop_name: &'a str,
    endpoint: &'a str,
    bound: Option<(Instant, &'a dyn Fn() -> bool)>,
}

impl OwnerProvider for CodexOwnerProvider<'_> {
    type Snapshot = Source;
    type Identity = FileStamp;

    fn read(&self) -> Result<Source, LaneError> {
        read_source(self.owner_home, self.loop_name)
    }

    fn due(&self, source: &Source, now: u64) -> bool {
        source.needs_refresh(now)
    }

    fn identity(&self, source: &Source) -> Result<FileStamp, LaneError> {
        source
            .stamp
            .ok_or_else(|| failure("credential-sign-in", "source identity is absent"))
    }

    fn refresh(&self, source: &Source) -> Result<Option<Source>, LaneError> {
        refresh_request_bound(source, self.endpoint, self.bound).map(Some)
    }

    fn publish(&self, next: &Source, expected: FileStamp) -> Result<bool, LaneError> {
        publish_owner(self.owner_home, self.loop_name, next, expected, self.bound)
    }
}

// The structural record describes owner authority, never a worker refresh grant.
pub(super) struct ClaudeSource {
    pub(super) oauth: Value,
    pub(super) expires_ms: u64,
    pub(super) stamp: Option<FileStamp>,
}

impl ClaudeSource {
    pub(super) fn parse(document: &Value) -> Result<Self, LaneError> {
        let oauth = &document["claudeAiOauth"];
        let object = oauth.as_object().ok_or_else(|| {
            failure(
                "credential-sign-in",
                "Claude claudeAiOauth object is absent",
            )
        })?;
        let fields = [
            "accessToken",
            "refreshToken",
            "expiresAt",
            "refreshTokenExpiresAt",
            "scopes",
            "subscriptionType",
            "subscriptionTypeSource",
            "rateLimitTier",
        ];
        if object.len() != fields.len() || fields.iter().any(|key| !object.contains_key(*key)) {
            return Err(failure(
                "credential-sign-in",
                "Claude owner credential fields differ from the recorded schema",
            ));
        }
        for field in ["accessToken", "refreshToken"] {
            if !oauth[field].as_str().is_some_and(|value| {
                value.len() == 108 && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            }) {
                return Err(failure(
                    "credential-sign-in",
                    format!("Claude {field} has an invalid opaque token shape"),
                ));
            }
        }
        for field in ["expiresAt", "refreshTokenExpiresAt"] {
            if !oauth[field]
                .as_u64()
                .is_some_and(|value| (1_000_000_000_000..10_000_000_000_000).contains(&value))
            {
                return Err(failure(
                    "credential-sign-in",
                    format!("Claude {field} is not a 13-digit millisecond epoch"),
                ));
            }
        }
        let printable = |value: &Value| {
            value.as_str().is_some_and(|text| {
                !text.is_empty()
                    && text.len() <= 256
                    && text.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            })
        };
        if !oauth["scopes"].as_array().is_some_and(|values| {
            !values.is_empty() && values.len() <= 64 && values.iter().all(printable)
        }) {
            return Err(failure(
                "credential-sign-in",
                "Claude scopes are not bounded printable strings",
            ));
        }
        for field in [
            "subscriptionType",
            "subscriptionTypeSource",
            "rateLimitTier",
        ] {
            if !printable(&oauth[field]) {
                return Err(failure(
                    "credential-sign-in",
                    format!("Claude {field} is not a bounded printable string"),
                ));
            }
        }
        Ok(Self {
            oauth: oauth.clone(),
            expires_ms: oauth["expiresAt"].as_u64().unwrap_or_default(),
            stamp: None,
        })
    }

    pub(super) fn worker_file(&self) -> Vec<u8> {
        // Neither refresh authority nor plugin state crosses this allow-list
        // (proto:superlooplane:claude-owner-credential-encoding).
        let mut oauth = serde_json::Map::new();
        for key in [
            "accessToken",
            "expiresAt",
            "scopes",
            "subscriptionType",
            "subscriptionTypeSource",
            "rateLimitTier",
        ] {
            oauth.insert(key.into(), self.oauth[key].clone());
        }
        let mut bytes = json!({"claudeAiOauth":oauth}).to_string().into_bytes();
        bytes.push(b'\n');
        bytes
    }

    pub(super) const fn needs_refresh(&self, now: u64) -> bool {
        self.expires_ms
            <= now
                .saturating_add(REFRESH_AHEAD.as_secs())
                .saturating_mul(1000)
    }
}

/// Callers hold the loop refresh lock through this operation and worker publication.
/// This preserves the identity check followed by rename; it is not an atomic CAS.
pub(super) fn refresh_provider<P: OwnerProvider>(
    provider: &P,
    now: u64,
    before_publish: impl FnOnce(),
) -> Result<P::Snapshot, LaneError> {
    let source = provider.read()?;
    if !provider.due(&source, now) {
        return Ok(source);
    }
    let expected = provider.identity(&source)?;
    let next = provider.refresh(&source)?;
    let next = match (provider.read(), next) {
        // The old secret is spent. The Windows publication compares the stamp itself and
        // waits for a program that holds the source, so the new one is not dropped here.
        (Err(_), Some(next)) if cfg!(windows) => next,
        (current, next) => {
            let current = current?;
            if provider.identity(&current)? != expected {
                return Ok(current);
            }
            let Some(next) = next else {
                return Ok(current);
            };
            next
        }
    };
    before_publish();
    if provider.publish(&next, expected)? {
        Ok(next)
    } else {
        provider.read()
    }
}

pub(super) fn refresh_if_due(
    owner_home: &Path,
    loop_name: &str,
    endpoint: &str,
    now: u64,
) -> Result<Source, LaneError> {
    refresh_if_due_with(owner_home, loop_name, endpoint, now, || {})
}

pub(super) fn refresh_if_due_with(
    owner_home: &Path,
    loop_name: &str,
    endpoint: &str,
    now: u64,
    before_publish: impl FnOnce(),
) -> Result<Source, LaneError> {
    refresh_provider(
        &CodexOwnerProvider {
            owner_home,
            loop_name,
            endpoint,
            bound: None,
        },
        now,
        before_publish,
    )
}

/// Access-only authority selected under the caller's loop refresh guard.
pub struct DoorAuthority {
    pub bytes: Vec<u8>,
    pub expires_unix: u64,
    pub refresh_due_unix: u64,
    pub refreshed: bool,
}

/// Select and, when due, renew owner authority without taking a second lock.
///
/// # Errors
/// Refuses an unusable source, failed renewal, stop, or insufficient access lifetime.
pub fn door_authority_under_lock(
    owner_home: &Path,
    loop_name: &str,
    endpoint: &str,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
) -> Result<DoorAuthority, LaneError> {
    if stopped() || Instant::now() >= deadline {
        return Err(failure(
            "credential-door-timeout",
            "publication time exhausted",
        ));
    }
    let now = now_seconds()?;
    let provider = CodexOwnerProvider {
        owner_home,
        loop_name,
        endpoint,
        bound: Some((deadline, stopped)),
    };
    let before = provider.read()?;
    let source = refresh_provider(&provider, now, || {})?;
    door_lifetime(source.expires_at, deadline, stopped)?;
    Ok(DoorAuthority {
        bytes: source.worker_file(),
        expires_unix: source.expires_at,
        refresh_due_unix: source.refresh_due_unix(),
        refreshed: before.stamp != source.stamp && before.needs_refresh(now),
    })
}

pub(super) fn door_lifetime(
    expires_unix: u64,
    deadline: Instant,
    stopped: &dyn Fn() -> bool,
) -> Result<(), LaneError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let margin = remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0) + 2;
    if stopped() || remaining.is_zero() {
        return Err(failure(
            "credential-door-timeout",
            "publication time exhausted",
        ));
    }
    if expires_unix <= now_seconds()?.saturating_add(margin) {
        return Err(failure(
            "credential-door-lifetime",
            "access authority ends before the admitted call",
        ));
    }
    Ok(())
}

/// Synthetic sign-ins and a token endpoint for the tests of both platforms.
#[cfg(test)]
pub mod fixtures {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::time::Duration;

    use serde_json::{Value, json};

    pub fn claude_document(expires_ms: u64) -> Value {
        json!({
            "claudeAiOauth": {
                "accessToken": "A".repeat(108), "refreshToken": "R".repeat(108),
                "expiresAt": expires_ms, "refreshTokenExpiresAt": 9_999_999_999_999_u64,
                "scopes": ["a".repeat(16), "b".repeat(14), "c".repeat(16), "d".repeat(12), "e".repeat(12), "f".repeat(25)],
                "subscriptionType": "abc", "subscriptionTypeSource": "fixture", "rateLimitTier": "t".repeat(22)
            },
            "mcpOAuth": {"fixture-plugin": {"accessToken": "", "discoveryState": {"oauthMetadataFound": true}}}
        })
    }

    pub fn encoded(bytes: &[u8]) -> String {
        const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut result = String::new();
        for part in bytes.chunks(3) {
            let first = part[0];
            result.push(char::from(DIGITS[usize::from(first >> 2)]));
            let second = part.get(1).copied().unwrap_or_default();
            result.push(char::from(
                DIGITS[usize::from(((first & 3) << 4) | (second >> 4))],
            ));
            if part.len() > 1 {
                let third = part.get(2).copied().unwrap_or_default();
                result.push(char::from(
                    DIGITS[usize::from(((second & 15) << 2) | (third >> 6))],
                ));
                if part.len() > 2 {
                    result.push(char::from(DIGITS[usize::from(third & 63)]));
                }
            }
        }
        result
    }

    pub fn token(exp: u64) -> String {
        format!(
            "header.{}.signature",
            encoded(json!({"exp":exp}).to_string().as_bytes())
        )
    }

    pub fn source(exp: u64, label: &str) -> Value {
        json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "tokens": {
                "id_token": token(exp),
                "access_token": token(exp),
                "refresh_token": format!("fixture-refresh-{label}"),
                "account_id": "fixture-account"
            },
            "last_refresh": "2026-10-05T00:00:00Z"
        })
    }

    pub fn fixture_endpoint(
        status: &str,
        response: Value,
    ) -> (String, std::thread::JoinHandle<Value>) {
        fixture_endpoint_with(status, response, || {})
    }

    pub fn fixture_endpoint_with(
        status: &str,
        response: Value,
        on_request: impl FnOnce() + Send + 'static,
    ) -> (String, std::thread::JoinHandle<Value>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fixture endpoint");
        let url = format!("http://{}/token", listener.local_addr().expect("address"));
        let status = status.to_owned();
        let handle = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().expect("fixture request");
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("bounded fixture");
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            let body_start = loop {
                let count = client.read(&mut chunk).expect("read fixture request");
                assert!(count > 0, "request ended before headers");
                request.extend_from_slice(&chunk[..count]);
                if let Some(index) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    break index + 4;
                }
                assert!(request.len() < 8192, "fixture headers exceeded bound");
            };
            let headers = String::from_utf8_lossy(&request[..body_start]);
            let length = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .expect("content length");
            while request.len() - body_start < length {
                let count = client.read(&mut chunk).expect("read fixture body");
                assert!(count > 0, "request body ended early");
                request.extend_from_slice(&chunk[..count]);
            }
            let received: Value = serde_json::from_slice(&request[body_start..body_start + length])
                .expect("JSON request");
            on_request();
            let body = response.to_string();
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            client.write_all(reply.as_bytes()).expect("fixture reply");
            received
        });
        (url, handle)
    }
}
