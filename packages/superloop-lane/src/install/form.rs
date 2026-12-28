//! Requests, reports and the generation record of an installation, as values.
//!
//! Nothing here reads or changes the host. The generation record of this file belongs to
//! a container installation, which exists on Unix alone; the tests cover it on every host.

#[cfg(any(unix, test))]
use std::path::Path;
use std::path::PathBuf;
use std::time::Instant;

use serde_json::{Value, json};

use crate::error::LaneError;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum InstallScope {
    Full,
    ProxyRecord,
}

#[derive(Clone)]
pub struct InstallRequest {
    pub loop_name: String,
    pub pilot: bool,
    pub scope: InstallScope,
    pub dry_run: bool,
    pub repair: bool,
    pub podman_bin: Option<PathBuf>,
    /// Empty until the build report supplies the runtime default.
    pub data_dir: PathBuf,
    /// Empty until runtime sibling or installed defaults are resolved.
    pub proxy_bin: PathBuf,
    pub unit_dir: Option<PathBuf>,
}

/// Explicit path movement at an idle installation.
#[derive(Clone, Debug)]
pub struct ProxyMoveRequest {
    pub loop_name: String,
    pub proxy_bin: Option<PathBuf>,
    pub dry_run: bool,
    pub expect_digest: Option<String>,
}

impl ProxyMoveRequest {
    /// Parse the move's two-phase command without changing ordinary install selection.
    ///
    /// # Errors
    ///
    /// Refuses missing, duplicate, and mixed options.
    pub fn parse(args: &[String]) -> Result<Self, LaneError> {
        let mut pilot = false;
        let mut move_proxy = false;
        let mut loop_name = None;
        let mut proxy_bin = None;
        let mut dry_run = false;
        let mut expect_digest = None;
        let mut words = args.iter();
        while let Some(word) = words.next() {
            match word.as_str() {
                "--pilot" if !pilot => pilot = true,
                "--move-proxy" if !move_proxy => move_proxy = true,
                "--dry-run" if !dry_run => dry_run = true,
                "--proxy-bin" if proxy_bin.is_none() => {
                    proxy_bin =
                        Some(PathBuf::from(words.next().ok_or_else(|| {
                            LaneError::input("usage", "--proxy-bin needs a file")
                        })?));
                }
                "--expect-digest" if expect_digest.is_none() => {
                    expect_digest = Some(
                        words
                            .next()
                            .ok_or_else(|| {
                                LaneError::input("usage", "--expect-digest needs a digest")
                            })?
                            .clone(),
                    );
                }
                word if !word.starts_with('-') && loop_name.is_none() => {
                    loop_name = Some(word.to_owned());
                }
                _ => {
                    return Err(LaneError::input(
                        "usage",
                        format!("unknown or duplicate move option {word}"),
                    ));
                }
            }
        }
        let loop_name = loop_name.ok_or_else(|| LaneError::input("usage", "move needs a loop"))?;
        loop_home::validate_name(&loop_name)
            .map_err(|error| LaneError::input("usage", error.message()))?;
        if !pilot || !move_proxy || dry_run == expect_digest.is_some() {
            return Err(LaneError::input(
                "usage",
                "install --pilot LOOP --move-proxy needs exactly one of --dry-run and --expect-digest HEX",
            ));
        }
        if expect_digest.as_ref().is_some_and(|digest: &String| {
            digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            return Err(LaneError::input(
                "usage",
                "--expect-digest needs 64 hex digits",
            ));
        }
        Ok(Self {
            loop_name,
            proxy_bin,
            dry_run,
            expect_digest: expect_digest.map(|digest| digest.to_ascii_lowercase()),
        })
    }
}

impl InstallRequest {
    /// Parse the loop-scoped install form.
    ///
    /// # Errors
    ///
    /// Refuses an absent, repeated or unknown option.
    pub fn parse(args: &[String]) -> Result<Self, LaneError> {
        let mut loop_name = None;
        let mut pilot = false;
        let mut refresh_proxy = false;
        let mut dry_run = false;
        let mut podman_bin = None;
        let mut data_dir = None;
        let mut proxy_bin = None;
        let mut unit_dir = None;
        let mut index = 0;
        while index < args.len() {
            match args[index].as_str() {
                "--pilot" if !pilot => pilot = true,
                "--refresh-proxy" if !refresh_proxy => refresh_proxy = true,
                "--dry-run" if !dry_run => dry_run = true,
                "--podman-bin" | "--data-dir" | "--proxy-bin" | "--unit-dir" => {
                    let option = args[index].as_str();
                    let value = args.get(index + 1).ok_or_else(|| {
                        LaneError::input("usage", format!("{option} needs a value"))
                    })?;
                    if value.is_empty() {
                        return Err(LaneError::input(
                            "usage",
                            format!("{option} needs a nonempty value"),
                        ));
                    }
                    let slot = match option {
                        "--podman-bin" => &mut podman_bin,
                        "--data-dir" => &mut data_dir,
                        "--unit-dir" => &mut unit_dir,
                        _ => &mut proxy_bin,
                    };
                    if slot.replace(value.clone()).is_some() {
                        return Err(LaneError::input("usage", format!("{option} repeated")));
                    }
                    index += 1;
                }
                word if !word.starts_with('-') && loop_name.is_none() => {
                    loop_name = Some(word.to_owned());
                }
                other => {
                    return Err(LaneError::input(
                        "usage",
                        format!("unexpected install argument {other}"),
                    ));
                }
            }
            index += 1;
        }
        if refresh_proxy && !pilot {
            return Err(LaneError::input(
                "usage",
                "--refresh-proxy requires --pilot",
            ));
        }
        Ok(Self {
            loop_name: loop_name.ok_or_else(|| LaneError::input("usage", "install [--pilot [--refresh-proxy]] LOOP [--dry-run] [--podman-bin FILE] [--data-dir DIR] [--proxy-bin FILE]"))?,
            pilot,
            scope: if refresh_proxy { InstallScope::ProxyRecord } else { InstallScope::Full },
            dry_run,
            repair: false,
            podman_bin: podman_bin.map(PathBuf::from),
            data_dir: data_dir.map(PathBuf::from).unwrap_or_default(),
            proxy_bin: proxy_bin.map(PathBuf::from).unwrap_or_default(),
            unit_dir: unit_dir.map(PathBuf::from),
        })
    }
}

pub fn blocked_install(request: &InstallRequest, holder: &[String], started: Instant) -> Value {
    json!({"schema":1,"command":"install","pilot":request.pilot,"loop":request.loop_name,"dry_run":true,"blocked":true,"busy":holder,"actions":[],"changed":0,"wall_seconds":started.elapsed().as_secs_f64()})
}

#[cfg(any(unix, test))]
pub struct GenerationRecord<'a> {
    pub image_digest: &'a str,
    pub codex_sha256: &'a str,
    pub codex_host_sha256: &'a str,
    pub tools_commit: &'a str,
    pub template_dir: &'a Path,
    pub socket_dir: &'a Path,
    pub unit_dir: &'a Path,
    pub proxy_bin: &'a Path,
    pub proxy_sha256: &'a str,
    pub init_sha256: &'a str,
    pub codex_image_program: &'a str,
    pub source_fingerprint: &'a str,
    pub payloads: &'a [crate::build::payload::InstallPayload],
    pub loop_home: &'a Path,
    pub image_hash: &'a str,
}

#[cfg(any(unix, test))]
pub fn preparing_generation(fields: &GenerationRecord<'_>) -> Result<Value, LaneError> {
    let mut generation = json!({
        "schema":1,"phase":"preparing","image_digest":fields.image_digest,
        "codex_sha256":fields.codex_sha256,"codex_host_sha256":fields.codex_host_sha256,
        "tools_commit":fields.tools_commit,"template_dir":fields.template_dir,
        "socket_dir":fields.socket_dir,"unit_dir":fields.unit_dir,
        "proxy_bin":fields.proxy_bin,"proxy_sha256":fields.proxy_sha256,
        "init_sha256":fields.init_sha256,"codex_image_program":fields.codex_image_program,
        "source_fingerprint":fields.source_fingerprint
    });
    vendor_generation_fields(
        &mut generation,
        fields.payloads,
        fields.loop_home,
        fields.image_hash,
    )?;
    Ok(generation)
}

#[cfg(any(unix, test))]
pub fn validate_generation(path: &Path, bytes: &[u8]) -> Result<Value, LaneError> {
    if bytes.len() > 65_536 {
        return Err(LaneError::input(
            "install-generation",
            format!("{} exceeds 65536 bytes", path.display()),
        ));
    }
    let record: Value = serde_json::from_slice(bytes).map_err(|error| {
        LaneError::input("install-generation", format!("{}: {error}", path.display()))
    })?;
    if record["schema"] != 1 || !matches!(record["phase"].as_str(), Some("preparing" | "complete"))
    {
        return Err(LaneError::input(
            "install-generation",
            format!("{} has an unknown form", path.display()),
        ));
    }
    crate::build::payload::check_claude_generation(&record)?;
    Ok(record)
}

#[cfg(any(unix, test))]
pub fn vendor_generation_fields(
    record: &mut Value,
    payloads: &[crate::build::payload::InstallPayload],
    loop_root: &Path,
    hash: &str,
) -> Result<(), LaneError> {
    let object = record
        .as_object_mut()
        .ok_or_else(|| LaneError::operation("install-generation", "generation is not an object"))?;
    if !payloads
        .iter()
        .any(|payload| payload.vendor == crate::build::payload::CODEX)
    {
        for key in ["codex_sha256", "codex_host_sha256", "codex_image_program"] {
            object.remove(key);
        }
    }
    for payload in payloads {
        object.insert(payload.vendor.hash_key.into(), json!(payload.sha256));
        object.insert(
            payload.vendor.program_key.into(),
            json!(payload.image_program),
        );
        if payload.vendor == crate::build::payload::CLAUDE {
            object.insert(
                "claude_template_dir".into(),
                json!(payload.template(loop_root, hash)),
            );
        }
    }
    Ok(())
}

#[cfg(any(unix, test))]
pub fn generation_matches(
    record: &Value,
    image_digest: &str,
    codex_sha256: &str,
    tools_commit: &str,
    template_dir: &Path,
    socket_dir: &Path,
) -> bool {
    record["image_digest"] == image_digest
        && if codex_sha256.is_empty() {
            record.get("codex_sha256").is_none()
        } else {
            record["codex_sha256"] == codex_sha256
        }
        && record["tools_commit"] == tools_commit
        && record["template_dir"] == template_dir.display().to_string()
        && record["socket_dir"] == socket_dir.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::{
        GenerationRecord, InstallRequest, InstallScope, blocked_install, generation_matches,
        preparing_generation, validate_generation,
    };
    use serde_json::json;
    use std::path::Path;

    /// ´test:unit:install-generation-rejects-a-changed-socket-directory´
    #[test]
    fn install_generation_rejects_a_changed_socket_directory() {
        let record = json!({"image_digest":"sha256:abc","codex_sha256":"def","tools_commit":"ghi","template_dir":"/fixture/template","socket_dir":"/fixture/sockets"});
        let template = Path::new("/fixture/template");
        assert!(generation_matches(
            &record,
            "sha256:abc",
            "def",
            "ghi",
            template,
            Path::new("/fixture/sockets")
        ));
        assert!(!generation_matches(
            &record,
            "sha256:abc",
            "def",
            "ghi",
            template,
            Path::new("/fixture/other-sockets")
        ));
    }

    /// ´test:unit:install-generation-form-is-read-back-and-refuses-another´
    #[test]
    fn install_generation_form_is_read_back_and_refuses_another() {
        let place = Path::new("/fixture");
        let record = preparing_generation(&GenerationRecord {
            image_digest: "sha256:abc",
            codex_sha256: "def",
            codex_host_sha256: "host",
            tools_commit: "ghi",
            template_dir: place,
            socket_dir: place,
            unit_dir: place,
            proxy_bin: place,
            proxy_sha256: "proxy",
            init_sha256: "init",
            codex_image_program: "/program",
            source_fingerprint: "source",
            payloads: &[],
            loop_home: place,
            image_hash: "abc",
        })
        .expect("record");
        assert_eq!(record["phase"], "preparing");
        // Without a Codex payload the record names none of its pins.
        assert!(record.get("codex_sha256").is_none());
        let read = |record: &serde_json::Value| {
            validate_generation(place, record.to_string().as_bytes()).map_err(|error| error.kind)
        };
        assert_eq!(read(&record), Ok(record.clone()));
        for (key, value) in [("schema", json!(2)), ("phase", json!("other"))] {
            let mut other = record.clone();
            other[key] = value;
            assert_eq!(read(&other), Err("install-generation"), "{key}");
        }
        assert!(validate_generation(place, &vec![b' '; 65_537]).is_err());
    }

    /// ´test:unit:install-request-refuses-repeated-and-dependent-options´
    #[test]
    fn install_request_refuses_repeated_and_dependent_options() {
        let parse = |words: &[&str]| {
            InstallRequest::parse(&words.iter().map(|word| (*word).into()).collect::<Vec<_>>())
        };
        let request = parse(&["--pilot", "alpha", "--dry-run"]).expect("request");
        assert!(request.pilot && request.dry_run && request.scope == InstallScope::Full);
        let blocked = blocked_install(&request, &["holder".into()], std::time::Instant::now());
        assert_eq!(blocked["blocked"], true);
        assert_eq!(blocked["busy"], json!(["holder"]));
        for words in [
            &[][..],
            &["alpha", "beta"],
            &["alpha", "--dry-run", "--dry-run"],
            &["alpha", "--refresh-proxy"],
            &["alpha", "--data-dir"],
        ] {
            assert!(
                parse(words).is_err_and(|error| error.kind == "usage"),
                "{words:?}"
            );
        }
    }
}
