//! Compute frame and operation-specific evidence.

pub use execute_command::door_record::valid_detail;
use serde_json::{Value, json};

pub(super) const DEADLINE_MS: u64 = 1_800_000;
pub(super) const MAX_DEADLINE_MS: u64 = 86_400_000;
pub(super) const NODE_SCRIPT: &str = include_str!("compute_node.py");

pub(super) fn candidate(args: &[Vec<u8>]) -> bool {
    args.len() == 2 && !args[1].starts_with(b"git-")
}

pub(super) fn parse(
    args: &[Vec<u8>],
    alias: &str,
    declared_wrapper: &str,
) -> Result<Vec<String>, &'static str> {
    if args.len() != 2 || args[0] != alias.as_bytes() {
        return Err("door-caller-authority-refusal");
    }
    let command = std::str::from_utf8(&args[1]).map_err(|_| "door-compute-words-refusal")?;
    let (wrapper, tail) = command.split_once(' ').unwrap_or((command, ""));
    if wrapper != declared_wrapper {
        return Err("door-compute-wrapper-refusal");
    }
    let words: Vec<_> = tail.split(' ').map(str::to_owned).collect();
    if command.len() > 4096
        || words.len() > 64
        || words.iter().any(|word| {
            word.is_empty()
                || word.len() > 256
                || !word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_./:=+,-~^@%#".contains(&b))
        })
    {
        return Err("door-compute-words-refusal");
    }
    validate_words(&words)?;
    Ok(words)
}

pub use execute_command::checks::compute::shape;
use execute_command::checks::compute::validate_words;

pub(super) fn pending(words: &[String]) -> Value {
    json!({"words":words,"checkout_path":null,"checkout_ref":null,"checkout_commit":null,
        "wrapper_exit_status":null,"wrapper_wall_seconds":null,
        "wrapper_user_cpu_seconds":null,"wrapper_system_cpu_seconds":null,"preparation_wall_seconds":null,
        "tree_clean":null,"tree_change_count":null,"discarded":null})
}

pub(super) fn finish(reply: &mut Value, words: &[String], bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    let report = text
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("RUN-REPORT "));
    let wall = report.and_then(|line| {
        line.split_whitespace().find_map(|word| {
            word.strip_prefix("wall=")?
                .strip_suffix('s')?
                .parse::<f64>()
                .ok()
        })
    });
    let exit = report.and_then(|line| {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix("exit=")?.parse::<i64>().ok())
    });
    if report.is_some() {
        reply["run_report"] =
            json!({"wall_seconds":wall.filter(|wall| wall.is_finite()), "exit_status":exit});
    }
    let metadata = text
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("DOOR-COMPUTE "))
        .and_then(|line| serde_json::from_str::<Value>(line).ok());
    let mut detail = pending(words);
    if reply["reason"] == "door-complete" {
        if let Some(metadata) =
            metadata.filter(|m| valid_detail(&m["detail"]) && m["detail"]["words"] == json!(words))
        {
            detail = metadata["detail"].clone();
            let reason = metadata["reason"].as_str().unwrap_or_default();
            if matches!(
                reason,
                "door-complete"
                    | "door-compute-root-refusal"
                    | "door-compute-refresh-refusal"
                    | "door-compute-preparation-held"
                    | "door-compute-lane-ref-absent"
                    | "door-compute-tool-refusal"
                    | "door-compute-retired-run"
                    | "door-request-deadline"
            ) {
                reply["reason"] = json!(reason);
            } else {
                reply["reason"] = json!("door-compute-evidence-refusal");
            }
            if reason == "door-complete" {
                let measured = detail["wrapper_wall_seconds"].as_f64();
                let measured_cpu = ["wrapper_user_cpu_seconds", "wrapper_system_cpu_seconds"]
                    .iter()
                    .all(|key| detail[*key].as_f64().is_some());
                // The report measures the inner command; the node measures the
                // complete wrapper. Permit one decimal place of report rounding.
                if measured.is_none()
                    || !measured_cpu
                    || detail["wrapper_exit_status"] != reply["compute_exit_status"]
                {
                    reply["reason"] = json!("door-compute-evidence-refusal");
                } else if report.is_some() {
                    match (wall.filter(|wall| wall.is_finite() && *wall >= 0.0), exit) {
                        (Some(inner), Some(exit))
                            if measured.is_some_and(|outer| inner <= outer + 0.1)
                                && Some(exit) == reply["compute_exit_status"].as_i64() => {}
                        (Some(_), Some(_)) => {
                            reply["reason"] = json!("door-compute-report-contradiction");
                        }
                        _ => reply["reason"] = json!("door-compute-report-refusal"),
                    }
                }
            }
        } else if matches!(reply["compute_exit_status"].as_i64(), Some(126 | 127))
            || text.lines().any(|line| line == "DOOR-COMPUTE-TOOL-REFUSAL")
        {
            reply["reason"] = json!("door-compute-tool-refusal");
        } else {
            reply["reason"] = json!("door-compute-evidence-refusal");
        }
        if reply["reason"] != "door-complete" {
            reply["status"] = json!(125);
        }
    }
    reply["compute"] = detail;
}

#[cfg(test)]
mod tests {
    use super::{pending, valid_detail};
    use serde_json::json;

    /// The checkout lies on the node, so a path of a Windows host is no evidence.
    ///
    /// ´test:unit:compute-checkout-path-is-a-node-path-on-every-host´
    #[test]
    fn compute_checkout_path_is_a_node_path_on_every_host() {
        let mut detail = pending(&["make".to_owned(), "check".to_owned()]);
        for (path, valid) in [
            ("/srv/runs/alpha", true),
            (r"D:\runs\alpha", false),
            ("D:/runs/alpha", false),
        ] {
            detail["checkout_path"] = json!(path);
            assert_eq!(valid_detail(&detail), valid, "{path}");
        }
    }
}
