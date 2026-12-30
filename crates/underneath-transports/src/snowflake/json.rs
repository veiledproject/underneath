//! JSON, as much of it as the answers of the broker take.
//!
//! A value is kept as the text it was read from, and taken apart when it is
//! asked for. Nothing here calls itself, so no depth of nesting matters.

/// Returns `text` as a string of JSON.
pub(super) fn quoted(text: &str) -> String {
    use std::fmt::Write as _;
    let mut quoted = String::with_capacity(text.len().saturating_add(2));
    quoted.push('"');
    for each in text.chars() {
        match each {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            each if u32::from(each) < 0x20 => {
                // Writing to a string cannot fail.
                let _ = write!(quoted, "\\u{:04x}", u32::from(each));
            }
            each => quoted.push(each),
        }
    }
    quoted.push('"');
    quoted
}

/// Returns the value of `key` in `object`.
pub(super) fn member<'a>(object: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = object.trim().strip_prefix('{')?.trim_start();
    while !rest.starts_with('}') {
        let (name, after) = first(rest)?;
        let (value, after) = first(after.trim_start().strip_prefix(':')?.trim_start())?;
        if string(name)? == key {
            return Some(value);
        }
        rest = next(after)?;
    }
    None
}

/// Returns the first value of `array`.
pub(super) fn first_of(array: &str) -> Option<&str> {
    let inside = array.trim().strip_prefix('[')?.trim_start();
    if inside.starts_with(']') {
        return None;
    }
    first(inside).map(|(value, _)| value)
}

/// Returns the text of the string `value`.
pub(super) fn string(value: &str) -> Option<String> {
    let inside = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut text = String::with_capacity(inside.len());
    let mut rest = inside.chars();
    while let Some(each) = rest.next() {
        if each != '\\' {
            text.push(each);
            continue;
        }
        text.push(match rest.next()? {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'u' => {
                let unit = unit(&mut rest)?;
                if (0xd800..0xdc00).contains(&unit) {
                    // The first half of a character beyond the first 65,536.
                    let second = rest
                        .next()
                        .zip(rest.next())
                        .filter(|pair| *pair == ('\\', 'u'))
                        .and_then(|_| unit_of(&mut rest))?;
                    char::decode_utf16([unit, second]).next()?.ok()?
                } else {
                    char::from_u32(unit.into())?
                }
            }
            each @ ('"' | '\\' | '/') => each,
            _ => return None,
        });
    }
    Some(text)
}

fn unit(rest: &mut std::str::Chars<'_>) -> Option<u16> {
    unit_of(rest)
}

fn unit_of(rest: &mut std::str::Chars<'_>) -> Option<u16> {
    let (digits, after) = rest.as_str().split_at_checked(4)?;
    if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    *rest = after.chars();
    u16::from_str_radix(digits, 16).ok()
}

/// Goes past the comma after a value, or stops at the end of what holds it.
fn next(after: &str) -> Option<&str> {
    let after = after.trim_start();
    match after.strip_prefix(',') {
        Some(more) => Some(more.trim_start()),
        None => after.starts_with(['}', ']']).then_some(after),
    }
}

/// Splits `text` after the value it begins with.
fn first(text: &str) -> Option<(&str, &str)> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for (place, byte) in text.bytes().enumerate() {
        let ends = if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            !in_string && depth == 0
        } else {
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => depth = depth.saturating_add(1),
                b'}' | b']' if depth > 0 => depth = depth.saturating_sub(1),
                // A number or a word ends before this.
                b'}' | b']' | b',' | b':' if depth == 0 => {
                    let (value, after) = text.split_at_checked(place)?;
                    let value = value.trim_end();
                    return (!value.is_empty()).then_some((value, after));
                }
                _ => {}
            }
            depth == 0 && matches!(byte, b'}' | b']')
        };
        if ends {
            return text.split_at_checked(place.saturating_add(1));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_found_and_read() {
        let text = r#" { "a" : [1, {"b":"]}"}, "\"x"] , "n":-1.5e3,"t" :true, "s\u0061":"\u20ac\ud83d\ude00\n\/\\" } "#;
        assert_eq!(member(text, "a").unwrap(), r#"[1, {"b":"]}"}, "\"x"]"#);
        assert_eq!(first_of(member(text, "a").unwrap()).unwrap(), "1");
        assert_eq!(member(text, "n").unwrap(), "-1.5e3");
        assert_eq!(member(text, "t").unwrap(), "true");
        assert_eq!(
            string(member(text, "sa").unwrap()).unwrap(),
            "\u{20ac}\u{1f600}\n/\\"
        );
        assert_eq!(member(text, "none"), None);
        assert_eq!(first_of("[]"), None);
        for text in ["", "a\"b\\c\r\n\u{1}d\u{20ac}"] {
            assert_eq!(string(&quoted(text)).unwrap(), text);
        }
    }

    #[test]
    fn what_is_cut_or_wrong_is_none() {
        let whole = r#"{"a":{"b":["c\"",2]},"d":"e"}"#;
        for cut in 0..whole.len() {
            assert_eq!(member(whole.get(..cut).unwrap(), "z"), None);
        }
        for wrong in [
            r#""\ud83d""#,
            r#""\u12""#,
            r#""\q""#,
            "\"",
            "abc",
            r#""\ud83dx\u0041""#,
        ] {
            assert_eq!(string(wrong), None, "{wrong}");
        }
        let deep = "[".repeat(100_000);
        assert_eq!(member(&format!("{{\"a\":{deep}"), "a"), None);
        assert_eq!(member("{\"a\" 1}", "a"), None);
    }
}
