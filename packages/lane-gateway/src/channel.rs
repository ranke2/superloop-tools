//! Exact-path transport to the calling loop's private request journal.
//!
//! # Test index
//!
//! | Test | Area | Claim |
//! |------|------|-------|
//! | [`windows_helper_refusal_of_the_host_keeps_its_name`] |  | — |
//! | [`windows_layer_refusals_carry_the_listed_words`] |  | — |

use crate::GatewayError;
use request_core::Request;
use serde_json::{Value, json};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use request_core::OWNER_INPUT_CAP as CAP;
fn failure(detail: impl Into<String>) -> GatewayError {
    GatewayError::RequestChannel(detail.into())
}

/// The error of a helper that ended without success, from its diagnostic.
#[cfg(unix)]
fn helper_failure(diagnostic: String) -> GatewayError {
    failure(diagnostic)
}

/// Words by which the helper and the platform layer below it name a refusal of the host.
#[cfg(windows)]
const HOST_REFUSALS: [&str; 7] = [
    "access-policy-mismatch",
    "durability-undeclared",
    "host-unsupported",
    "identity-strength-insufficient",
    "name-not-representable",
    "unmeasured-combination",
    "untrusted-replacer",
];

/// The error of a helper that ended without success, from its diagnostic.
///
/// The helper names a refusal of the host by the class of its diagnostic object, or by a word
/// before a colon in the detail of a general class. That refusal keeps its name, because a
/// repeated call cannot succeed. A conflict or an uncertain commit stays one whatever its detail
/// says, because the caller then reads the journal to learn whether its change is stored.
#[cfg(windows)]
fn helper_failure(diagnostic: String) -> GatewayError {
    let record = serde_json::from_str::<Value>(&diagnostic).unwrap_or_default();
    let (Some(class), Some(detail)) = (record["class"].as_str(), record["detail"].as_str()) else {
        return failure(diagnostic);
    };
    let mut parts = detail.split(": ");
    match class {
        "requests-conflict" | "requests-commit-uncertain" => failure(diagnostic),
        word if HOST_REFUSALS.contains(&word) && !detail.starts_with(&format!("{word}: ")) => {
            GatewayError::RequestHostUnsupported(format!("{word}: {detail}"))
        }
        _ if parts.any(|part| HOST_REFUSALS.contains(&part)) => {
            GatewayError::RequestHostUnsupported(detail.to_owned())
        }
        _ => failure(diagnostic),
    }
}

/// Whether the helper reports a changed stored state or a commit of unknown outcome.
pub fn is_commit_conflict(error: &GatewayError) -> bool {
    let GatewayError::RequestChannel(detail) = error else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(detail) else {
        return false;
    };
    matches!(
        value["class"].as_str(),
        Some("requests-conflict" | "requests-commit-uncertain")
    )
}

/// An explicit executable and registry binding, never an estate-wide journal.
#[derive(Clone, Debug)]
pub struct RequestChannel {
    helper: PathBuf,
    registry: PathBuf,
    loop_name: String,
}

impl RequestChannel {
    /// Bind the helper and registry by absolute path.
    ///
    /// # Errors
    /// Refuses a relative path or an empty loop name before executing anything.
    pub fn new(
        helper: PathBuf,
        registry: PathBuf,
        loop_name: String,
    ) -> Result<Self, GatewayError> {
        if !helper.is_absolute() || !registry.is_absolute() || loop_name.is_empty() {
            return Err(failure(
                "absolute helper, absolute registry and loop name required",
            ));
        }
        Ok(Self {
            helper,
            registry,
            loop_name,
        })
    }

    pub(crate) fn configured() -> Result<Self, GatewayError> {
        let helper = std::env::var_os("SUPERLOOP_GATEWAY_REQUESTS_HELPER")
            .or_else(|| option_env!("SUPERLOOP_GATEWAY_REQUESTS_HELPER").map(Into::into))
            .ok_or_else(|| failure("SUPERLOOP_GATEWAY_REQUESTS_HELPER is unset"))?;
        let registry = std::env::var_os("PERMISSION_TRIAGE_LOOP_REGISTRY")
            .ok_or_else(|| failure("PERMISSION_TRIAGE_LOOP_REGISTRY is unset"))?;
        let loop_name = std::env::var("SUPERLOOP_GATEWAY_LOOP")
            .map_err(|_| failure("SUPERLOOP_GATEWAY_LOOP is unset"))?;
        Self::new(helper.into(), registry.into(), loop_name)
    }

    pub(crate) fn loop_name(&self) -> &str {
        &self.loop_name
    }

    pub(crate) fn gateway_rows(
        &self,
        gateway_id: &str,
        pending_only: bool,
    ) -> Result<Vec<Request>, GatewayError> {
        let reply = self.call(
            if pending_only {
                "--owner-gateway-pending"
            } else {
                "--owner-gateway-rows"
            },
            "",
            &self.loop_name,
            Some(&json!({"schema":1,"gateway_id":gateway_id})),
        )?;
        serde_json::from_value(reply["rows"].clone())
            .map_err(|error| failure(format!("gateway rows: {error}")))
    }

    pub(crate) fn change(
        &self,
        action: &str,
        records: &[Request],
        document: Option<Value>,
    ) -> Result<Value, GatewayError> {
        let document = document.unwrap_or(Value::Null);
        let ids = if action == "file" {
            records.iter().map(|row| row.id.clone()).collect::<Vec<_>>()
        } else {
            vec![
                document["id"]
                    .as_str()
                    .ok_or_else(|| failure("gateway change identity absent"))?
                    .to_owned(),
            ]
        };
        let preimages = ids
            .iter()
            .map(|id| json!({"id":id,"token":null}))
            .collect::<Vec<_>>();
        let mut input = json!({"schema":1,"scope":{"kinds":["gateway-proposal"],"operations":[action]},
            "preimages":preimages,"records":records,"document":document,"id":null,
            "pending":false,"now_ns":request_core::now_ns().map_err(|error| failure(error.to_string()))?,
            "publication":null});
        let preview = self.call(
            "--owner-scoped-preview",
            action,
            &self.loop_name,
            Some(&input),
        )?;
        input["preimages"] = preview["before_tokens"].clone();
        match self.call(
            "--owner-scoped-commit",
            action,
            &self.loop_name,
            Some(&input),
        ) {
            Ok(reply) => Ok(reply),
            Err(error) if is_commit_conflict(&error) => {
                let observed = self.call(
                    "--owner-rows",
                    "",
                    &self.loop_name,
                    Some(&json!({"schema":1,"ids":ids})),
                );
                let Ok(observed) = observed else {
                    return Err(error);
                };
                let row = &observed["rows"][0]["record"];
                let applied = match action {
                    "file" => records.first().is_some_and(|record| {
                        serde_json::to_value(record).is_ok_and(|value| row == &value)
                    }),
                    "claim" => row["service_claim"] == input["document"]["claim"],
                    "complete" => {
                        row["service_claim"] == input["document"]["claim"]
                            && row["service_result"] == input["document"]["result"]
                    }
                    "withdraw" => row["waiter_gone"] == true,
                    _ => false,
                };
                if applied {
                    return Ok(json!({"schema":1,"rows":observed["rows"],"result":null}));
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }
    pub(super) fn call(
        &self,
        phase: &str,
        action: &str,
        loop_name: &str,
        input: Option<&Value>,
    ) -> Result<Value, GatewayError> {
        let mut command = Command::new(&self.helper);
        #[cfg(windows)]
        crate::windows::own_console_group(&mut command);
        command.arg(phase);
        if matches!(phase, "--owner-scoped-preview" | "--owner-scoped-commit") {
            command.arg(action);
        }
        command
            .args(["--loop", loop_name])
            .env("PERMISSION_TRIAGE_LOOP_REGISTRY", &self.registry)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let bytes = input
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|error| failure(error.to_string()))?
            .unwrap_or_default();
        if bytes.len() as u64 > CAP {
            return Err(failure(format!(
                "owner input bytes={} exceeds cap={CAP}",
                bytes.len()
            )));
        }
        let mut child = command
            .spawn()
            .map_err(|error| failure(format!("{}: {error}", self.helper.display())))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| failure("helper stdin absent"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| failure("helper stderr absent"))?;
        let writer = std::thread::spawn(move || stdin.write_all(&bytes));
        let errors = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr.take(65_537).read_to_end(&mut bytes).map(|_| bytes)
        });
        let mut output = Vec::new();
        let read = child
            .stdout
            .take()
            .ok_or_else(|| failure("helper stdout absent"))?
            .take(CAP + 1)
            .read_to_end(&mut output);
        if read.is_err() || output.len() as u64 > CAP {
            let _killed = child.kill();
        }
        let status = child.wait().map_err(|error| failure(error.to_string()));
        let written = writer
            .join()
            .map_err(|_| failure("helper input thread failed"))?;
        let diagnostic = errors
            .join()
            .map_err(|_| failure("helper error thread failed"))?
            .map_err(|error| failure(error.to_string()))?;
        read.map_err(|error| failure(error.to_string()))?;
        if !status?.success() {
            return Err(helper_failure(
                String::from_utf8_lossy(&diagnostic).into_owned(),
            ));
        }
        written.map_err(|error| failure(error.to_string()))?;
        if output.len() as u64 > CAP || diagnostic.len() > 65_536 {
            return Err(failure("helper output exceeds cap"));
        }
        serde_json::from_slice(&output)
            .map_err(|error| failure(format!("invalid helper reply: {error}")))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use superloop_cli_common::platform::access::AccessError;
    use superloop_cli_common::platform::confine::ConfineError;
    use superloop_cli_common::platform::dir::DirError;
    use superloop_cli_common::platform::identity::IdentityError;
    use superloop_cli_common::platform::lock::LockError;
    use superloop_cli_common::platform::validate_component;

    /// The class or a word before a colon names a host refusal. A conflict and an uncertain commit
    /// stay what they are, and text that merely mentions a word stays a failed request.
    ///
    /// ´test:unit:windows-helper-refusal-of-the-host-keeps-its-name´
    #[test]
    fn windows_helper_refusal_of_the_host_keeps_its_name() {
        let answer = |class: &str, detail: &str| {
            helper_failure(json!({"class":class,"detail":detail}).to_string() + "\n")
        };
        for word in HOST_REFUSALS {
            let named = format!("{word}: the property");
            let wrapped = format!("loop registry entry fixture: {named}");
            for (class, detail, expected) in [
                (word, "the property", &named),
                (word, &named, &named),
                ("requests-helper", &named, &named),
                ("requests-permission", &wrapped, &wrapped),
                ("requests-storage", &wrapped, &wrapped),
            ] {
                let error = answer(class, detail);
                assert!(matches!(error, GatewayError::RequestHostUnsupported(_)));
                assert_eq!(&error.to_string(), expected);
            }
            for class in ["requests-conflict", "requests-commit-uncertain"] {
                assert!(is_commit_conflict(&answer(class, &named)), "{class}");
            }
            for detail in [
                format!("the property {word}"),
                format!("unknown field `{word}`, expected `schema`"),
            ] {
                assert!(matches!(
                    answer("requests-helper", &detail),
                    GatewayError::RequestChannel(_)
                ));
            }
        }
        let refusal = "host-unsupported: requests-helper requires a request store";
        for diagnostic in [refusal, "", r#"{"class":"host-unsupported"}"#] {
            assert!(matches!(
                helper_failure(diagnostic.to_owned()),
                GatewayError::RequestChannel(detail) if detail == diagnostic
            ));
        }
    }

    /// The texts that the platform layer gives its refusals, behind the path that the helper puts
    /// before them, are recognised by every listed word. `durability-undeclared` is a class of the
    /// helper itself. A held, an absent and an inexpressible object is a failure and no refusal of
    /// the host.
    ///
    /// ´test:unit:windows-layer-refusals-carry-the-listed-words´
    #[test]
    fn windows_layer_refusals_carry_the_listed_words() {
        let found = || "other accounts modify".to_owned();
        let answer = |detail: &str| {
            let detail = format!(r"D:\loops\alpha: {detail}");
            helper_failure(json!({"class":"requests-helper","detail":detail}).to_string())
        };
        let refusals = [
            AccessError::Mismatch {
                expected: "owner full".to_owned(),
                found: found(),
            }
            .to_string(),
            AccessError::UntrustedReplacer { found: found() }.to_string(),
            IdentityError::RoleUnavailable("loop").to_string(),
            IdentityError::RoleName.to_string(),
            IdentityError::EntryNotInForce.to_string(),
            LockError::Unsupported("a lock file").to_string(),
            ConfineError::Unmeasured("the requested form".to_owned()).to_string(),
            validate_component("nul".as_ref())
                .expect_err("device name")
                .to_string(),
        ];
        for refusal in &refusals {
            assert!(
                matches!(answer(refusal), GatewayError::RequestHostUnsupported(_)),
                "{refusal}"
            );
        }
        for word in HOST_REFUSALS {
            assert!(
                word == "durability-undeclared"
                    || refusals.iter().any(|refusal| refusal.starts_with(word)),
                "{word}"
            );
        }
        for failure in [
            DirError::Busy.to_string(),
            DirError::NotFound.to_string(),
            AccessError::NotExpressible { found: found() }.to_string(),
        ] {
            assert!(
                matches!(answer(&failure), GatewayError::RequestChannel(_)),
                "{failure}"
            );
        }
    }
}
