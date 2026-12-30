//! AMP caches: the name a page has in one, a request in the path of a page,
//! and an answer in a page.

use aws_lc_rs::digest;

use crate::base64;

/// Returns `bytes` in the letters that may stand in a path.
pub(super) fn for_a_path(bytes: &[u8]) -> String {
    let text = base64::encode(bytes).replace('+', "-").replace('/', "_");
    text.trim_end_matches('=').to_owned()
}

/// Returns the label a cache has for the pages of `domain`, by the rules of the
/// AMP project.
pub(super) fn label(domain: &str) -> Option<String> {
    let domain = domain.to_ascii_lowercase();
    if domain.parse::<std::net::IpAddr>().is_ok() || !domain.contains('.') {
        return Some(hashed(&domain));
    }
    let labels: Option<Vec<String>> = domain
        .split('.')
        .map(|label| match label.strip_prefix("xn--") {
            Some(coded) => punycode::decode(coded),
            None => Some(label.to_owned()),
        })
        .collect();
    let mut plain = labels?.join(".").replace('-', "--").replace('.', "-");
    let mut third = plain.chars().skip(2);
    if third.next() == Some('-') && third.next() == Some('-') {
        plain = format!("0-{plain}-0");
    }
    let label = if plain.is_ascii() {
        plain
    } else {
        format!("xn--{}", punycode::encode(&plain)?)
    };
    Some(if label.len() > 63 {
        hashed(&domain)
    } else {
        label
    })
}

/// The label of a domain that has none of the first kind.
fn hashed(domain: &str) -> String {
    let hash = digest::digest(&digest::SHA256, domain.as_bytes());
    let mut label = String::new();
    let (mut bits, mut left) = (0_u32, 0_u32);
    let mut push = |bits: u32| {
        let digit = usize::try_from(bits & 31).unwrap_or(0);
        label.extend(
            b"abcdefghijklmnopqrstuvwxyz234567"
                .get(digit)
                .map(|digit| char::from(*digit)),
        );
    };
    for byte in hash.as_ref() {
        bits = (bits & 0xff) << 8 | u32::from(*byte);
        left = left.saturating_add(8);
        while left >= 5 {
            left = left.saturating_sub(5);
            push(bits >> left);
        }
    }
    if left > 0 {
        push(bits << 5_u32.saturating_sub(left));
    }
    label
}

/// Returns the data in the page `html`: the text of its `pre` elements, whose
/// first letter is the version.
pub(super) fn page(html: &[u8]) -> Option<Vec<u8>> {
    let html = std::str::from_utf8(html).ok()?;
    let mut text = String::new();
    let mut inside = false;
    let mut rest = html;
    while let Some((before, tag)) = rest.split_once('<') {
        if inside {
            text.push_str(before);
        }
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->")?.1;
            continue;
        }
        let (tag, after) = tag.split_once('>')?;
        rest = after;
        let end = tag
            .find(|each: char| each.is_ascii_whitespace())
            .unwrap_or(tag.len());
        let name = tag.get(..end)?;
        if name.eq_ignore_ascii_case("pre") {
            if inside {
                return None;
            }
            inside = true;
        } else if name.eq_ignore_ascii_case("/pre") {
            inside = false;
            // Between two there may be nothing else.
            text.push(' ');
        }
    }
    if inside {
        return None;
    }
    let text: String = plain(&text)?.split_ascii_whitespace().collect();
    base64::decode_all(text.strip_prefix('0')?)
}

/// Returns `text` with each character reference replaced that a cache may put
/// in the place of one of the data's.
fn plain(text: &str) -> Option<String> {
    let mut plain = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, reference)) = rest.split_once('&') {
        plain.push_str(before);
        let (name, after) = reference.split_once(';')?;
        rest = after;
        plain.push(match name {
            "plus" => '+',
            "sol" => '/',
            "equals" => '=',
            "nbsp" => ' ',
            _ => {
                let number = name.strip_prefix('#')?;
                let code = match number.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => number.parse(),
                };
                char::from_u32(code.ok()?)?
            }
        });
    }
    plain.push_str(rest);
    Some(plain)
}

/// Letters beyond ASCII in the names of domains (RFC 3492).
mod punycode {
    /// Returns the value a digit stands for.
    fn value(digit: u8) -> Option<u32> {
        match digit {
            b'a'..=b'z' => Some(u32::from(digit.checked_sub(b'a')?)),
            b'0'..=b'9' => u32::from(digit.checked_sub(b'0')?).checked_add(26),
            _ => None,
        }
    }

    fn digit(value: u32) -> Option<char> {
        let digits = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let digit = digits.get(usize::try_from(value).ok()?)?;
        Some(char::from(*digit))
    }

    fn adapt(delta: u32, count: u32, is_first: bool) -> Option<u32> {
        let mut delta = delta.checked_div(if is_first { 700 } else { 2 })?;
        delta = delta.checked_add(delta.checked_div(count)?)?;
        let mut bias = 0_u32;
        while delta > 455 {
            delta /= 35;
            bias = bias.checked_add(36)?;
        }
        let more = delta.checked_mul(36)?.checked_div(delta.checked_add(38)?)?;
        bias.checked_add(more)
    }

    fn threshold(at: u32, bias: u32) -> u32 {
        at.saturating_sub(bias).clamp(1, 26)
    }

    pub(super) fn decode(text: &str) -> Option<String> {
        let (basic, coded) = text.rsplit_once('-').unwrap_or(("", text));
        let mut letters: Vec<char> = basic.chars().collect();
        let (mut code, mut place, mut bias) = (128_u32, 0_u32, 72_u32);
        let mut digits = coded.bytes();
        while digits.len() > 0 {
            let before = place;
            let (mut weight, mut at) = (1_u32, 36_u32);
            loop {
                let digit = value(digits.next()?)?;
                place = place.checked_add(digit.checked_mul(weight)?)?;
                let threshold = threshold(at, bias);
                if digit < threshold {
                    break;
                }
                weight = weight.checked_mul(36_u32.checked_sub(threshold)?)?;
                at = at.checked_add(36)?;
            }
            let count = u32::try_from(letters.len()).ok()?.checked_add(1)?;
            bias = adapt(place.checked_sub(before)?, count, before == 0)?;
            code = code.checked_add(place.checked_div(count)?)?;
            place = place.checked_rem(count)?;
            letters.insert(usize::try_from(place).ok()?, char::from_u32(code)?);
            place = place.checked_add(1)?;
        }
        Some(letters.into_iter().collect())
    }

    pub(super) fn encode(text: &str) -> Option<String> {
        let letters: Vec<u32> = text.chars().map(u32::from).collect();
        let mut coded: String = text.chars().filter(char::is_ascii).collect();
        let basic = u32::try_from(coded.len()).ok()?;
        if basic > 0 {
            coded.push('-');
        }
        let (mut code, mut delta, mut bias, mut done) = (128_u32, 0_u32, 72_u32, basic);
        while usize::try_from(done).ok()? < letters.len() {
            let next = letters
                .iter()
                .copied()
                .filter(|letter| *letter >= code)
                .min()?;
            let more = next.checked_sub(code)?.checked_mul(done.checked_add(1)?)?;
            delta = delta.checked_add(more)?;
            code = next;
            for letter in &letters {
                if *letter < code {
                    delta = delta.checked_add(1)?;
                }
                if *letter != code {
                    continue;
                }
                let (mut left, mut at) = (delta, 36_u32);
                loop {
                    let threshold = threshold(at, bias);
                    if left < threshold {
                        break;
                    }
                    let over = left.checked_sub(threshold)?;
                    let base = 36_u32.checked_sub(threshold)?;
                    coded.push(digit(threshold.checked_add(over.checked_rem(base)?)?)?);
                    left = over.checked_div(base)?;
                    at = at.checked_add(36)?;
                }
                coded.push(digit(left)?);
                bias = adapt(delta, done.checked_add(1)?, done == basic)?;
                delta = 0;
                done = done.checked_add(1)?;
            }
            delta = delta.checked_add(1)?;
            code = code.checked_add(1)?;
        }
        Some(coded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of the AMP project's documents and of the reference
    /// implementation's tests.
    #[test]
    fn a_domain_has_the_label_caches_give_it() {
        for (domain, expected) in [
            ("example.com", "example-com"),
            ("foo.example.com", "foo-example-com"),
            ("foo-example.com", "foo--example-com"),
            ("xn--57hw060o.com", "xn---com-p33b41770a"),
            ("en-us.example.com", "0-en--us-example-com-0"),
        ] {
            assert_eq!(label(domain).as_deref(), Some(expected), "{domain}");
        }
        let long = format!("{}.example.com", "a".repeat(63));
        assert_eq!(label(&long).unwrap().len(), 52);
        assert_eq!(hashed("").len(), 52);
        assert!(hashed("").starts_with("4oymiquy7qobjgx36tejs35zeqt24qpemsnzgtfeswmrw6csxbkq"));
        assert_eq!(label("xn--\u{e9}.com"), None);
        for coded in ["bcher-kva", "mnchen-3ya", "ihqwcrb4cv8a8dqg056pqjye"] {
            assert_eq!(
                punycode::encode(&punycode::decode(coded).unwrap()).unwrap(),
                coded
            );
        }
    }

    #[test]
    fn the_data_of_a_page_is_read() {
        let page_of = |body: &str| page(format!("<!doctype html><html>{body}</html>").as_bytes());
        assert_eq!(page_of("<pre>0aGVsbG8=</pre>").unwrap(), b"hello");
        assert_eq!(
            page_of("x<PRE class=a>\n0aG\nVs</pre>y<!-- <pre> --><pre>bG8&#61;</pre>").unwrap(),
            b"hello"
        );
        assert_eq!(page_of("<pre>0</pre>").unwrap(), b"");
        for wrong in [
            "",
            "<pre>1aGVsbG8=</pre>",
            "<pre>0aGVsbG8=",
            "<pre>0<pre></pre>",
            "<pre>0a</pre>",
            "<pre>0&</pre>",
        ] {
            assert_eq!(page_of(wrong), None, "{wrong}");
        }
        assert_eq!(for_a_path(&[0xfb, 0xff, 0]), "-_8A");
        assert_eq!(for_a_path(&[0xff]), "_w");
    }
}
