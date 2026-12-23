//! `.env` parsing for `kaps run`. Values are taken literally: there is no `$VAR`
//! expansion, because secrets often contain a `$`.
use crate::error::{KapsError, Result};

pub type Vars = Vec<(String, String)>;

/// Errors name the line but never quote it, since it may hold a secret.
pub fn parse(text: &str) -> Result<Vars> {
    let mut vars = Vec::new();
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut line = 1;
    while !rest.is_empty() {
        let (current, after) = rest.split_once('\n').unwrap_or((rest, ""));
        let body = current.trim();
        if body.is_empty() || body.starts_with('#') {
            rest = after;
            line += 1;
            continue;
        }
        let bad = |what: &str| KapsError::usage(format!("line {line} of the env file {what}"));
        let offset = rest.find('=').filter(|i| *i < current.len());
        let offset = offset.ok_or_else(|| bad("is not NAME=value"))?;
        let name = rest[..offset].trim();
        let name = name.strip_prefix("export ").unwrap_or(name).trim();
        let valid = |c: char| c.is_ascii_alphanumeric() || c == '_';
        if name.is_empty() || !name.chars().all(valid) || name.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(bad("has an invalid variable name"));
        }
        let raw = rest[offset + 1..].trim_start_matches([' ', '\t']);
        let (value, end) = match raw.chars().next() {
            Some(quote @ ('"' | '\'')) => {
                quoted(&raw[1..], quote).ok_or_else(|| bad("has a quote that is never closed"))?
            }
            _ => {
                let value = raw.split('\n').next().unwrap_or("");
                let plain = value.find(" #").map_or(value, |i| &value[..i]);
                (plain.trim().to_owned(), value.len())
            }
        };
        if value.contains('\0') {
            return Err(bad("contains a NUL character"));
        }
        vars.push((name.to_owned(), value));
        // Continue after the value, which may have spanned several lines.
        let consumed = rest.len() - raw.len() + end;
        let next = rest[consumed..].find('\n').map_or(rest.len(), |i| consumed + i + 1);
        line += rest[..next].matches('\n').count();
        rest = &rest[next..];
    }
    Ok(vars)
}

/// Returns the value and how much of the text after `=` it used, both quotes included.
fn quoted(text: &str, quote: char) -> Option<(String, usize)> {
    let mut value = String::new();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            _ if c == quote => return Some((value, i + 2)),
            '\\' if quote == '"' => match chars.next()?.1 {
                'n' => value.push('\n'),
                'r' => value.push('\r'),
                't' => value.push('\t'),
                c @ ('"' | '\\' | '$') => value.push(c),
                other => value.extend(['\\', other]),
            },
            _ => value.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> String {
        let vars = parse(text).unwrap();
        assert_eq!(vars.len(), 1, "{vars:?}");
        assert_eq!(vars[0].0, "A");
        vars[0].1.clone()
    }

    #[test]
    fn reads_values_literally() {
        for (text, value) in [
            ("A=1", "1"),
            ("A = spaced out  ", "spaced out"),
            ("A=pa$$word#1", "pa$$word#1"),
            ("A=x # comment", "x"),
            ("A=", ""),
            ("export A=x=y\r\n", "x=y"),
            ("A='it is $literal \\n' # c", "it is $literal \\n"),
            (r#"A="a \"b\"\n\$c \d""#, "a \"b\"\n$c \\d"),
            ("A=\"line1\nline2\"\n", "line1\nline2"),
            ("\u{feff}A=bom", "bom"),
        ] {
            assert_eq!(one(text), value, "{text:?}");
        }
    }

    #[test]
    fn keeps_going_after_multiline_values() {
        let vars = parse("# c\n\nKEY=\"a\nb\"\nB=2\n").unwrap();
        assert_eq!(vars, [("KEY".into(), "a\nb".into()), ("B".into(), "2".into())]);
    }

    #[test]
    fn errors_have_the_right_line_and_no_secrets() {
        for (text, line) in [("A=1\nsecret", 2), ("A=\"1\n2\"\n1B=secret", 3), ("A='secret", 1)] {
            let err = parse(text).unwrap_err().to_string();
            assert!(err.contains(&format!("line {line} ")) && !err.contains("secret"), "{err}");
        }
    }
}
