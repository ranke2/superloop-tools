//! The accepted grammar of an SSH configuration, read as text on every host.

use super::Result;

pub(super) fn words(line: &str) -> Result<Vec<String>> {
    // The reviewed grammar accepts quoted option values but no shell expansion.
    let mut result = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    for c in line.chars() {
        if escaped {
            word.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if quote == Some(c) {
            quote = None;
            continue;
        }
        if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
            continue;
        }
        if quote.is_none() && c == '#' {
            break;
        }
        if quote.is_none() && c.is_whitespace() {
            if !word.is_empty() {
                result.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    if quote.is_some() || escaped {
        return Err("malformed SSH quoting".into());
    }
    if !word.is_empty() {
        result.push(word);
    }
    Ok(result)
}

pub(super) fn blocks(text: &str) -> Result<Vec<Vec<String>>> {
    let mut blocks = vec![Vec::new()];
    for line in text.split_inclusive('\n') {
        let tokens = words(line)?;
        if tokens.first().is_some_and(|word| {
            word.eq_ignore_ascii_case("match") || word.eq_ignore_ascii_case("include")
        }) {
            return Err("reconcile does not support Match or Include scopes".into());
        }
        if tokens
            .first()
            .is_some_and(|word| word.eq_ignore_ascii_case("host"))
        {
            blocks.push(Vec::new());
        }
        if let Some(block) = blocks.last_mut() {
            block.push(line.to_owned());
        }
    }
    Ok(blocks)
}
