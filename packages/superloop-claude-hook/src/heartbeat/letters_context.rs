//! Stateless inbox history, independent of heartbeat state and delivery receipts.

use super::letters::{self, Listing};
use super::machine;
use serde_json::{Value, json};
use session_core::host::user_root;
use std::path::Path;

#[must_use]
pub fn run(input: &[u8], state_dir: &Path) -> Option<Vec<u8>> {
    let payload: Value = serde_json::from_slice(input).ok()?;
    let event = payload["hook_event_name"].as_str()?;
    let cwd = payload["cwd"].as_str()?;
    let home = user_root().ok()?;
    let (owner, listing) = letters::inspect(cwd, &home);
    if matches!(listing, Listing::Failed(_)) {
        machine::record_letters_listing_failure(state_dir);
    }
    let mut feedback = match &listing {
        Listing::Failed(_) if event == "SessionStart" => {
            owner.as_ref().map_or_else(String::new, |name| {
                format!("Host steps: not asked. Ask: superloop-lane waits {name}")
            })
        }
        Listing::Failed(_) => String::new(),
        _ => listing.feedback(20),
    };
    if event == "SessionStart"
        && !matches!(listing, Listing::Failed(_))
        && let Some(owner) = owner
    {
        let line = loop_home::entry_listing::wait_summary(&home, &owner)
            .and_then(|output| {
                String::from_utf8(output.stdout).map_err(|_| "invalid host text".into())
            })
            .and_then(|text| {
                if text.is_empty()
                    || (text.starts_with("Host steps: ")
                        && text.len() <= 1024
                        && text
                            .trim_end()
                            .bytes()
                            .all(|b| b.is_ascii_graphic() || b == b' '))
                {
                    Ok(text)
                } else {
                    Err("invalid host summary".into())
                }
            })
            .unwrap_or_else(|error| {
                let reason: String = error
                    .chars()
                    .take(240)
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                format!("Host steps: not known ({reason}). Ask: superloop-lane waits {owner}")
            });
        if !line.is_empty() {
            if !feedback.is_empty() {
                feedback.push_str("\n\n");
            }
            feedback.push_str(line.trim_end());
        }
    }
    if feedback.is_empty() {
        return None;
    }
    serde_json::to_vec(&json!({"hookSpecificOutput": {
        "hookEventName": event, "additionalContext": feedback
    }}))
    .ok()
}
