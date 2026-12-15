//! A JSON reader, after RFC 8259, for the output of `cargo metadata` and
//! rustdoc.
//!
//! The parser keeps its own stack of open arrays and objects, so a deeply
//! nested input cannot overflow the thread's stack, and it refuses more
//! than [`MAX_DEPTH`] levels of nesting, which also bounds the recursion
//! that dropping a [`Value`] takes.

use std::collections::HashMap;
use std::fmt;
use std::ops::Index;

/// The deepest nesting of arrays and objects that [`parse`] accepts.
pub(crate) const MAX_DEPTH: usize = 128;

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(Object),
}

/// The value that indexing returns for a member or element that does not
/// exist.
static NULL: Value = Value::Null;

impl Value {
    /// Returns the member `key` of an object, or `None` for a missing
    /// member or a value that is not an object.
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        self.as_object()?.get(key)
    }

    /// Returns whether the value is `null`.
    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// Returns the text of a string.
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    /// Returns the elements of an array.
    pub(crate) fn as_array(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Returns the members of an object.
    pub(crate) fn as_object(&self) -> Option<&Object> {
        match self {
            Value::Object(members) => Some(members),
            _ => None,
        }
    }
}

/// Indexes an object by member name, giving `null` where there is none.
impl Index<&str> for Value {
    type Output = Value;

    fn index(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&NULL)
    }
}

/// Indexes an array by position, giving `null` where there is none.
impl Index<usize> for Value {
    type Output = Value;

    fn index(&self, at: usize) -> &Value {
        self.as_array()
            .and_then(|items| items.get(at))
            .unwrap_or(&NULL)
    }
}

impl PartialEq<&str> for Value {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}

impl PartialEq<bool> for Value {
    fn eq(&self, other: &bool) -> bool {
        *self == Value::Bool(*other)
    }
}

/// Writes the value as compact JSON. The recursion is as deep as the
/// value, which [`parse`] limits to [`MAX_DEPTH`].
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => f.write_str("null"),
            Value::Bool(value) => write!(f, "{value}"),
            Value::Number(number) => write!(f, "{number}"),
            Value::String(text) => write_string(f, text),
            Value::Array(items) => {
                f.write_str("[")?;
                for (at, item) in items.iter().enumerate() {
                    if at > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{item}")?;
                }
                f.write_str("]")
            }
            Value::Object(members) => {
                f.write_str("{")?;
                for (at, (name, value)) in members.iter().enumerate() {
                    if at > 0 {
                        f.write_str(",")?;
                    }
                    write_string(f, name)?;
                    write!(f, ":{value}")?;
                }
                f.write_str("}")
            }
        }
    }
}

/// Writes `text` as a JSON string, escaping what RFC 8259 requires.
fn write_string(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    f.write_str("\"")?;
    for character in text.chars() {
        match character {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            '\0'..='\u{1f}' => write!(f, "\\u{:04x}", u32::from(character))?,
            _ => write!(f, "{character}")?,
        }
    }
    f.write_str("\"")
}

/// A JSON number, kept as it was written.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Number(String);

/// Writes the number as it was written in the input.
impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The members of a JSON object, in the order the input gave them.
///
/// Where a name occurs more than once, every member is kept, and
/// [`Object::get`] returns the last.
#[derive(Clone, Debug, Default)]
pub(crate) struct Object {
    members: Vec<(String, Value)>,
    /// The position of the last member of each name.
    by_name: HashMap<String, usize>,
}

impl Object {
    fn push(&mut self, name: String, value: Value) {
        self.by_name.insert(name.clone(), self.members.len());
        self.members.push((name, value));
    }

    /// Returns the member named `key`.
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        let at = *self.by_name.get(key)?;
        self.members.get(at).map(|(_, value)| value)
    }

    /// Returns whether the object has a member named `key`.
    pub(crate) fn contains_key(&self, key: &str) -> bool {
        self.by_name.contains_key(key)
    }

    /// Returns the members' names, in order.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &String> {
        self.members.iter().map(|(name, _)| name)
    }

    /// Returns the members, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&String, &Value)> {
        self.members.iter().map(|(name, value)| (name, value))
    }
}

/// Indexes the members by name, giving `null` where there is none.
impl Index<&str> for Object {
    type Output = Value;

    fn index(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&NULL)
    }
}

impl PartialEq for Object {
    fn eq(&self, other: &Self) -> bool {
        self.members == other.members
    }
}

/// Why an input is not JSON, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Error {
    /// The offset in bytes from the start of the input.
    pub(crate) offset: usize,
    pub(crate) what: &'static str,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.what, self.offset)
    }
}

/// An array or object that has been opened and not yet closed.
enum Open {
    Array(Vec<Value>),
    /// The members so far, and the name of the member whose value comes
    /// next.
    Object(Object, String),
}

/// Parses `input`, which must hold exactly one JSON value, with optional
/// white space around it.
///
/// # Errors
///
/// Fails on anything RFC 8259 does not allow, on text that is not UTF-8,
/// and on nesting deeper than [`MAX_DEPTH`].
pub(crate) fn parse(input: &[u8]) -> Result<Value, Error> {
    let mut reader = Reader { input, at: 0 };
    let mut open: Vec<Open> = Vec::new();
    'values: loop {
        reader.skip_space();
        let start = reader.at;
        if let Some(b'[' | b'{') = reader.upcoming() {
            deeper(&open, start)?;
        }
        let mut value = match reader.upcoming() {
            Some(b'[') => {
                reader.at += 1;
                reader.skip_space();
                if reader.eat(b']') {
                    Value::Array(Vec::new())
                } else {
                    open.push(Open::Array(Vec::new()));
                    continue 'values;
                }
            }
            Some(b'{') => {
                reader.at += 1;
                reader.skip_space();
                if reader.eat(b'}') {
                    Value::Object(Object::default())
                } else {
                    let name = reader.name()?;
                    open.push(Open::Object(Object::default(), name));
                    continue 'values;
                }
            }
            Some(b'"') => Value::String(reader.string()?),
            Some(b't') => reader.literal("true", Value::Bool(true))?,
            Some(b'f') => reader.literal("false", Value::Bool(false))?,
            Some(b'n') => reader.literal("null", Value::Null)?,
            Some(b'-' | b'0'..=b'9') => Value::Number(reader.number()?),
            Some(_) => return Err(reader.error("expected a value")),
            None => return Err(reader.error("unexpected end of input")),
        };
        // Hand the value to the array or object it is in, closing every
        // one that ends after it.
        loop {
            reader.skip_space();
            match open.last_mut() {
                None => {
                    if reader.at < input.len() {
                        return Err(reader.error("trailing characters after the value"));
                    }
                    return Ok(value);
                }
                Some(Open::Array(items)) => {
                    items.push(value);
                    if reader.eat(b',') {
                        continue 'values;
                    }
                    if !reader.eat(b']') {
                        return Err(reader.error("expected `,` or `]`"));
                    }
                }
                Some(Open::Object(members, name)) => {
                    members.push(std::mem::take(name), value);
                    if reader.eat(b',') {
                        reader.skip_space();
                        *name = reader.name()?;
                        continue 'values;
                    }
                    if !reader.eat(b'}') {
                        return Err(reader.error("expected `,` or `}`"));
                    }
                }
            }
            value = match open.pop() {
                Some(Open::Array(items)) => Value::Array(items),
                Some(Open::Object(members, _)) => Value::Object(members),
                None => return Err(reader.error("internal error: nothing open")),
            };
        }
    }
}

/// Fails if one more array or object, opened at `at`, would nest too deep.
fn deeper(open: &[Open], at: usize) -> Result<(), Error> {
    if open.len() >= MAX_DEPTH {
        return Err(Error {
            offset: at,
            what: "nested too deeply",
        });
    }
    Ok(())
}

struct Reader<'a> {
    input: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn error(&self, what: &'static str) -> Error {
        Error {
            offset: self.at,
            what,
        }
    }

    fn upcoming(&self) -> Option<u8> {
        self.input.get(self.at).copied()
    }

    /// Steps over `byte` if it comes next, and returns whether it did.
    fn eat(&mut self, byte: u8) -> bool {
        let next = self.upcoming() == Some(byte);
        if next {
            self.at += 1;
        }
        next
    }

    /// Steps over the four characters RFC 8259 counts as white space.
    fn skip_space(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.upcoming() {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, Error> {
        if self.input[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(self.error("expected a value"))
        }
    }

    /// Reads a member's name and the `:` after it.
    fn name(&mut self) -> Result<String, Error> {
        if self.upcoming() != Some(b'"') {
            return Err(self.error("expected a member name"));
        }
        let name = self.string()?;
        self.skip_space();
        if !self.eat(b':') {
            return Err(self.error("expected `:`"));
        }
        Ok(name)
    }

    fn number(&mut self) -> Result<Number, Error> {
        let start = self.at;
        self.eat(b'-');
        match self.upcoming() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(self.error("expected a digit")),
        }
        if self.eat(b'.') {
            if !self.upcoming().is_some_and(|byte| byte.is_ascii_digit()) {
                return Err(self.error("expected a digit after `.`"));
            }
            self.digits();
        }
        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            if !self.upcoming().is_some_and(|byte| byte.is_ascii_digit()) {
                return Err(self.error("expected a digit in the exponent"));
            }
            self.digits();
        }
        // Every byte read is ASCII.
        let text = String::from_utf8_lossy(&self.input[start..self.at]).into_owned();
        Ok(Number(text))
    }

    fn digits(&mut self) {
        while self.upcoming().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
    }

    /// Reads a string, from its opening quote to its closing one.
    fn string(&mut self) -> Result<String, Error> {
        let start = self.at;
        self.at += 1;
        let mut bytes = Vec::new();
        loop {
            let Some(byte) = self.upcoming() else {
                return Err(self.error("unterminated string"));
            };
            match byte {
                b'"' => {
                    self.at += 1;
                    break;
                }
                b'\\' => {
                    self.at += 1;
                    self.escape(&mut bytes)?;
                }
                0..0x20 => return Err(self.error("control character in a string")),
                _ => {
                    bytes.push(byte);
                    self.at += 1;
                }
            }
        }
        String::from_utf8(bytes).map_err(|_| Error {
            offset: start,
            what: "string is not UTF-8",
        })
    }

    /// Reads the escape after a backslash and appends what it stands for.
    fn escape(&mut self, bytes: &mut Vec<u8>) -> Result<(), Error> {
        let Some(byte) = self.upcoming() else {
            return Err(self.error("unterminated string"));
        };
        self.at += 1;
        let character = match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => self.unicode()?,
            _ => {
                self.at -= 1;
                return Err(self.error("unknown escape"));
            }
        };
        let mut buffer = [0; 4];
        bytes.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
        Ok(())
    }

    /// Reads the hex digits of a `\u` escape, and a second escape after it
    /// where the first is the high half of a surrogate pair.
    fn unicode(&mut self) -> Result<char, Error> {
        let start = self.at - 2;
        let first = self.hex4()?;
        let code = match first {
            0xD800..=0xDBFF => {
                if !self.input[self.at..].starts_with(b"\\u") {
                    return Err(Error {
                        offset: start,
                        what: "unpaired surrogate",
                    });
                }
                self.at += 2;
                let second = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&second) {
                    return Err(Error {
                        offset: start,
                        what: "unpaired surrogate",
                    });
                }
                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
            }
            0xDC00..=0xDFFF => {
                return Err(Error {
                    offset: start,
                    what: "unpaired surrogate",
                });
            }
            _ => first,
        };
        char::from_u32(code).ok_or(Error {
            offset: start,
            what: "invalid code point",
        })
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let mut code = 0;
        for _ in 0..4 {
            let digit = self
                .upcoming()
                .and_then(|byte| char::from(byte).to_digit(16))
                .ok_or_else(|| self.error("expected four hex digits"))?;
            code = code * 16 + digit;
            self.at += 1;
        }
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(json: &str) -> Value {
        parse(json.as_bytes()).unwrap()
    }

    fn fails(json: &[u8]) -> Error {
        parse(json).unwrap_err()
    }

    #[test]
    fn the_examples_of_rfc_8259_are_read() {
        let image = text(
            r#"{
              "Image": {
                  "Width":  800,
                  "Height": 600,
                  "Title":  "View from 15th Floor",
                  "Thumbnail": {
                      "Url":    "http://www.example.com/image/481989943",
                      "Height": 125,
                      "Width":  100
                  },
                  "Animated" : false,
                  "IDs": [116, 943, 234, 38793]
                }
            }"#,
        );
        let image = &image["Image"];
        assert_eq!(image["Title"], "View from 15th Floor");
        assert_eq!(
            image["Thumbnail"]["Width"],
            Value::Number(Number("100".to_owned()))
        );
        assert_eq!(image["Animated"], Value::Bool(false));
        assert_eq!(image["IDs"][3], Value::Number(Number("38793".to_owned())));
        assert_eq!(
            image.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["Width", "Height", "Title", "Thumbnail", "Animated", "IDs"]
        );

        let places = text(
            r#"[
              {
                 "precision": "zip",
                 "Latitude":  37.7668,
                 "Longitude": -122.3959,
                 "Address":   "",
                 "City":      "SAN FRANCISCO",
                 "State":     "CA",
                 "Zip":       "94107",
                 "Country":   "US"
              },
              {
                 "precision": "zip",
                 "Latitude":  37.371991,
                 "Longitude": -122.026020,
                 "Address":   "",
                 "City":      "SUNNYVALE",
                 "State":     "CA",
                 "Zip":       "94085",
                 "Country":   "US"
              }
            ]"#,
        );
        assert_eq!(places.as_array().map(Vec::len), Some(2));
        assert_eq!(places[1]["City"], "SUNNYVALE");
        let Value::Number(longitude) = &places[1]["Longitude"] else {
            panic!("not a number");
        };
        assert_eq!(longitude.to_string(), "-122.026020");

        assert_eq!(text("\"Hello world!\""), "Hello world!");
        assert_eq!(text("42"), Value::Number(Number("42".to_owned())));
        assert_eq!(text("true"), Value::Bool(true));
        assert!(text(" \t\r\nnull\n").is_null());
    }

    #[test]
    fn escapes_are_decoded() {
        assert_eq!(text(r#""\"\\\/\b\f\n\r\t""#), "\"\\/\u{8}\u{c}\n\r\t");
        assert_eq!(text(r#""\u0041\u00e9\u20AC""#), "Aé€");
        // A surrogate pair is one character outside the Basic Multilingual
        // Plane.
        assert_eq!(text(r#""\uD834\uDD1E""#), "\u{1D11E}");
        assert_eq!(text(r#""\ud83d\ude00!""#), "\u{1F600}!");
        assert_eq!(text("\"\u{1F600} é\""), "\u{1F600} é");
        assert_eq!(text(r#""\u0000""#), "\0");
    }

    #[test]
    fn numbers_keep_their_text() {
        for written in [
            "0",
            "-0",
            "12",
            "-3.25",
            "1e3",
            "1E+2",
            "25e-1",
            "123456789012345678901234567890",
        ] {
            let Value::Number(number) = text(written) else {
                panic!("{written} is not a number");
            };
            assert_eq!(number.to_string(), written);
        }
    }

    #[test]
    fn nesting_is_read_to_the_limit_and_refused_beyond_it() {
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        let mut value = &text(&deep);
        for _ in 1..MAX_DEPTH {
            value = &value[0];
        }
        assert_eq!(*value, Value::Array(Vec::new()));
        let objects = format!("{}1{}", "{\"a\":".repeat(MAX_DEPTH), "}".repeat(MAX_DEPTH));
        assert!(parse(objects.as_bytes()).is_ok());

        let deeper = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert_eq!(
            fails(deeper.as_bytes()),
            Error {
                offset: MAX_DEPTH,
                what: "nested too deeply"
            }
        );
        // Far deeper than any stack would allow by recursion.
        let huge = "[".repeat(1_000_000);
        assert_eq!(fails(huge.as_bytes()).what, "nested too deeply");
    }

    #[test]
    fn malformed_inputs_fail_with_their_offset() {
        for (json, offset) in [
            (&b""[..], 0),
            (b"   ", 3),
            (b"[1,]", 3),
            (b"[1 2]", 3),
            (b"{\"a\" 1}", 5),
            (b"{\"a\":1,}", 7),
            (b"{a:1}", 1),
            (b"{\"a\":1", 6),
            (b"[", 1),
            (b"01", 1),
            (b"-", 1),
            (b"1.", 2),
            (b".5", 0),
            (b"1e", 2),
            (b"+1", 0),
            (b"tru", 0),
            (b"nul", 0),
            (b"True", 0),
            (b"\"abc", 4),
            (b"\"a\nb\"", 2),
            (b"\"\\x\"", 2),
            (b"\"\\u12\"", 5),
            (b"\"\\uD834\"", 1),
            (b"\"\\uD834\\u0041\"", 1),
            (b"\"\\uDD1E\"", 1),
            (b"\"\xff\"", 0),
            (b"\xef\xbb\xbf{}", 0),
            (b"1 2", 2),
            (b"{} x", 3),
            (b"NaN", 0),
            (b"[1,,2]", 3),
        ] {
            assert_eq!(
                fails(json).offset,
                offset,
                "{}",
                String::from_utf8_lossy(json)
            );
        }
    }

    #[test]
    fn a_value_is_written_back_as_compact_json() {
        let written = r#"{"a":[1,-2.5e3,true,false,null],"b":{"c":"q\"\\\n\r\t\u0001é"},"d":[]}"#;
        let value = text(written);
        assert_eq!(value.to_string(), written);
        assert_eq!(text(&value.to_string()), value);
    }

    #[test]
    fn a_missing_member_or_element_reads_as_null() {
        let value = text(r#"{"a": [1], "a": [2, 3]}"#);
        assert_eq!(value["a"][1], Value::Number(Number("3".to_owned())));
        assert!(value["b"].is_null());
        assert!(value["a"][2].is_null());
        assert!(value["a"]["x"].is_null());
        assert_eq!(value.as_object().unwrap().iter().count(), 2);
        assert!(value.as_object().unwrap().contains_key("a"));
    }

    #[test]
    fn the_output_of_cargo_metadata_is_read() {
        // Only the workspace's own packages: describing every dependency
        // offline needs each of them, for every platform and feature, in
        // Cargo's cache, which a fresh checkout does not have.
        let output = crate::cargo()
            .args([
                "metadata",
                "--format-version",
                "1",
                "--offline",
                "--locked",
                "--no-deps",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let metadata = parse(&output.stdout).unwrap();
        let packages = metadata["packages"].as_array().unwrap();
        let names: Vec<&str> = packages
            .iter()
            .filter_map(|package| package["name"].as_str())
            .collect();
        for name in ["underneath", "underneath-macros", "xtask", "standalone"] {
            assert!(names.contains(&name), "{name} is missing");
        }
        let crate_itself = packages
            .iter()
            .find(|package| package["name"].as_str() == Some("underneath"))
            .unwrap();
        let dependencies: Vec<&str> = crate_itself["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|dependency| dependency["name"].as_str())
            .collect();
        for name in ["arti-client", "tokio"] {
            assert!(dependencies.contains(&name), "{name} is missing");
        }
        assert_eq!(metadata["resolve"], Value::Null);
        assert!(metadata["workspace_root"].as_str().is_some());
    }
}
