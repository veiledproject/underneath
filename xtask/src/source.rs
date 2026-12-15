//! Reads Rust source into tokens, as the compiler's lexer does, so that
//! comments, whitespace and the contents of literals are never mistaken
//! for code. A check that matches lines of text can be evaded with a
//! comment inside a path, a space or a line break; one that matches tokens
//! cannot.
//!
//! Every token of a file is read, whatever `cfg` its item is under, so the
//! checks also cover code that no build on this machine compiles.

/// One token of a source file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Token {
    /// An identifier or keyword; a raw identifier without its `r#`.
    Ident(String),
    /// `::`
    Sep,
    /// Any other punctuation, one token per character.
    Punct(char),
    /// A string literal's contents, as written between its quotes.
    Text(String),
    /// A number, a character or a lifetime, none of which a check reads.
    Other,
}

/// A token and its line number, counted from 1.
#[derive(Clone, Debug)]
pub(crate) struct Lexed {
    pub(crate) token: Token,
    pub(crate) line: usize,
}

impl Lexed {
    /// Returns this token's identifier, if it is one.
    pub(crate) fn ident(&self) -> Option<&str> {
        match &self.token {
            Token::Ident(name) => Some(name),
            _ => None,
        }
    }

    /// Returns whether this token is the punctuation `c`.
    pub(crate) fn is(&self, c: char) -> bool {
        self.token == Token::Punct(c)
    }
}

/// Splits `text` into tokens.
pub(crate) fn tokens(text: &str) -> Vec<Lexed> {
    let chars: Vec<char> = text.chars().collect();
    let mut found = Vec::new();
    let mut line = 1;
    let mut at = 0;
    let word = |c: char| c.is_alphanumeric() || c == '_';
    while let Some(&c) = chars.get(at) {
        let next = chars.get(at + 1).copied();
        if c == '\n' {
            line += 1;
            at += 1;
        } else if c.is_whitespace() {
            at += 1;
        } else if c == '/' && next == Some('/') {
            while chars.get(at).is_some_and(|c| *c != '\n') {
                at += 1;
            }
        } else if c == '/' && next == Some('*') {
            // Block comments nest.
            let mut depth = 0;
            while let Some(&inside) = chars.get(at) {
                let after = chars.get(at + 1).copied();
                if inside == '/' && after == Some('*') {
                    depth += 1;
                    at += 2;
                } else if inside == '*' && after == Some('/') {
                    depth -= 1;
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if inside == '\n' {
                        line += 1;
                    }
                    at += 1;
                }
            }
        } else if c == '"' {
            let started = line;
            let literal = quoted(&chars, &mut at, &mut line);
            found.push(Lexed {
                token: Token::Text(literal),
                line: started,
            });
        } else if c == '\'' {
            // A character, or a lifetime, which has no closing quote.
            if next == Some('\\') {
                at += 3;
                while chars.get(at).is_some_and(|c| *c != '\'') {
                    at += 1;
                }
                at += 1;
            } else if chars.get(at + 2) == Some(&'\'') {
                at += 3;
            } else {
                at += 1;
                while chars.get(at).is_some_and(|c| word(*c)) {
                    at += 1;
                }
            }
            found.push(Lexed {
                token: Token::Other,
                line,
            });
        } else if c.is_ascii_digit() {
            while chars.get(at).is_some_and(|c| word(*c)) {
                at += 1;
            }
            found.push(Lexed {
                token: Token::Other,
                line,
            });
        } else if word(c) {
            let start = at;
            while chars.get(at).is_some_and(|c| word(*c)) {
                at += 1;
            }
            let name: String = chars[start..at].iter().collect();
            let started = line;
            let following = chars.get(at).copied();
            let prefix = matches!(name.as_str(), "r" | "b" | "br" | "c" | "cr");
            let raw = name.ends_with('r');
            if prefix && raw && following == Some('#') {
                let mut hashes = 0;
                while chars.get(at + hashes) == Some(&'#') {
                    hashes += 1;
                }
                if chars.get(at + hashes) == Some(&'"') {
                    at += hashes + 1;
                    let literal = raw_text(&chars, &mut at, &mut line, hashes);
                    found.push(Lexed {
                        token: Token::Text(literal),
                        line: started,
                    });
                } else if name == "r" && hashes == 1 {
                    // A raw identifier; the name after `r#` is read next.
                    at += 1;
                }
            } else if prefix && raw && following == Some('"') {
                at += 1;
                let literal = raw_text(&chars, &mut at, &mut line, 0);
                found.push(Lexed {
                    token: Token::Text(literal),
                    line: started,
                });
            } else if prefix && following == Some('"') {
                let literal = quoted(&chars, &mut at, &mut line);
                found.push(Lexed {
                    token: Token::Text(literal),
                    line: started,
                });
            } else if !(name == "b" && following == Some('\'')) {
                found.push(Lexed {
                    token: Token::Ident(name),
                    line,
                });
            }
        } else if c == ':' && next == Some(':') {
            found.push(Lexed {
                token: Token::Sep,
                line,
            });
            at += 2;
        } else {
            found.push(Lexed {
                token: Token::Punct(c),
                line,
            });
            at += 1;
        }
    }
    found
}

/// Returns the contents of the string literal whose opening quote is at
/// `at`, and leaves `at` after its closing quote.
fn quoted(chars: &[char], at: &mut usize, line: &mut usize) -> String {
    let mut literal = String::new();
    *at += 1;
    while let Some(&c) = chars.get(*at) {
        *at += 1;
        match c {
            '"' => break,
            '\\' => {
                literal.push(c);
                if let Some(&escaped) = chars.get(*at) {
                    if escaped == '\n' {
                        *line += 1;
                    }
                    literal.push(escaped);
                    *at += 1;
                }
            }
            _ => {
                if c == '\n' {
                    *line += 1;
                }
                literal.push(c);
            }
        }
    }
    literal
}

/// Returns the contents of a raw string literal from `at`, just after its
/// opening quote, up to the quote followed by `hashes` hashes, and leaves
/// `at` after them.
fn raw_text(chars: &[char], at: &mut usize, line: &mut usize, hashes: usize) -> String {
    let mut literal = String::new();
    while let Some(&c) = chars.get(*at) {
        *at += 1;
        if c == '"' && (0..hashes).all(|n| chars.get(*at + n) == Some(&'#')) {
            *at += hashes;
            break;
        }
        if c == '\n' {
            *line += 1;
        }
        literal.push(c);
    }
    literal
}

/// How a path is named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum How {
    /// Written out in full where it is used.
    Inline,
    /// Imported by `use` or `extern crate`, under another name if
    /// `renamed`.
    Bound { renamed: bool },
    /// Everything in it imported, by `use …::*`.
    Glob,
}

/// A complete path the code names. A `use` tree gives one for each leaf,
/// including the segments above it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    pub(crate) segments: Vec<String>,
    pub(crate) how: How,
    pub(crate) line: usize,
    /// The name a `use` or `extern crate` binds it to in the file: its last
    /// segment, or the name after `as`. `None` for a path written out in
    /// full, and for a glob.
    pub(crate) bound: Option<String>,
    /// The token where it starts, and where it ends, which is the token
    /// after its last segment. For a `use`, these are the leaf's tokens.
    pub(crate) at: usize,
    pub(crate) end: usize,
    /// Whether a `use` re-exports it beyond its module, with `pub` or
    /// `pub(…)`.
    pub(crate) exported: bool,
}

/// Returns every path of two or more segments in `tokens`, and everything a
/// `use` or `extern crate` imports.
pub(crate) fn paths(tokens: &[Lexed]) -> Vec<Path> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(lexed) = tokens.get(at) {
        let Some(name) = lexed.ident() else {
            at += 1;
            continue;
        };
        let next = tokens.get(at + 1);
        // `use<'a>` is the capture list of an `impl Trait`, not an import.
        if name == "use" && !next.is_some_and(|next| next.is('<')) {
            let from = found.len();
            let exported = exported(tokens, at);
            at = use_tree(tokens, at + 1, &mut Vec::new(), &mut found);
            for leaf in &mut found[from..] {
                leaf.exported = exported;
            }
        } else if name == "extern" && next.and_then(Lexed::ident) == Some("crate") {
            if let Some(krate) = tokens.get(at + 2).and_then(Lexed::ident) {
                let renamed = tokens.get(at + 3).and_then(Lexed::ident) == Some("as");
                let alias = tokens.get(at + 4).and_then(Lexed::ident);
                found.push(Path {
                    segments: vec![krate.to_owned()],
                    how: How::Bound { renamed },
                    line: lexed.line,
                    bound: Some(alias.filter(|_| renamed).unwrap_or(krate).to_owned()),
                    at,
                    end: at + 3,
                    exported: exported(tokens, at),
                });
            }
            at += 3;
        } else {
            let mut segments = vec![name.to_owned()];
            let start = at;
            at += 1;
            while tokens.get(at).is_some_and(|sep| sep.token == Token::Sep)
                && let Some(segment) = tokens.get(at + 1).and_then(Lexed::ident)
            {
                segments.push(segment.to_owned());
                at += 2;
            }
            if segments.len() > 1 {
                found.push(Path {
                    segments,
                    how: How::Inline,
                    line: lexed.line,
                    bound: None,
                    at: start,
                    end: at,
                    exported: false,
                });
            }
        }
    }
    found
}

/// Reads the `use` tree at `at` under `prefix`, adds its leaves to `found`,
/// and returns where it ends.
fn use_tree(
    tokens: &[Lexed],
    mut at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<Path>,
) -> usize {
    let depth = prefix.len();
    if tokens.get(at).is_some_and(|sep| sep.token == Token::Sep) {
        at += 1;
    }
    while let Some(lexed) = tokens.get(at) {
        if lexed.is('{') {
            at += 1;
            while let Some(inside) = tokens.get(at) {
                if inside.is('}') {
                    at += 1;
                    break;
                }
                let before = at;
                if !inside.is(',') {
                    at = use_tree(tokens, at, prefix, found);
                }
                // Skip a token that cannot start a tree, so that reading
                // always terminates.
                if at == before {
                    at += 1;
                }
            }
            break;
        }
        if lexed.is('*') {
            found.push(Path {
                segments: prefix.clone(),
                how: How::Glob,
                line: lexed.line,
                bound: None,
                at,
                end: at + 1,
                exported: false,
            });
            at += 1;
            break;
        }
        let Some(name) = lexed.ident() else {
            break;
        };
        // `self` in a group names the path above it.
        if name != "self" || prefix.is_empty() {
            prefix.push(name.to_owned());
        }
        at += 1;
        if tokens.get(at).is_some_and(|sep| sep.token == Token::Sep) {
            at += 1;
            continue;
        }
        let mut renamed = false;
        let mut bound = prefix.last().cloned();
        let leaf = at - 1;
        if tokens.get(at).and_then(Lexed::ident) == Some("as") {
            let alias = tokens.get(at + 1).and_then(Lexed::ident);
            renamed = alias != prefix.last().map(String::as_str);
            bound = alias.map(str::to_owned);
            at += 2;
        }
        found.push(Path {
            segments: prefix.clone(),
            how: How::Bound { renamed },
            line: lexed.line,
            bound,
            at: leaf,
            end: at,
            exported: false,
        });
        break;
    }
    prefix.truncate(depth);
    at
}

/// Returns whether the item whose keyword is at `at` is visible outside its
/// module, that is, whether `pub` or `pub(…)` precedes it.
pub(crate) fn exported(tokens: &[Lexed], at: usize) -> bool {
    let Some(mut before) = at.checked_sub(1) else {
        return false;
    };
    if tokens[before].is(')') {
        // Back up to the parenthesis that opens the restriction.
        while before > 0 && !tokens[before].is('(') {
            before -= 1;
        }
        let Some(keyword) = before.checked_sub(1) else {
            return false;
        };
        before = keyword;
    }
    tokens[before].ident() == Some("pub")
}

/// Returns what `path` may refer to once its first segment is replaced by
/// what the file's `use`s bind that name to: one path for each binding of
/// the name anywhere in the file, since this reader knows no scopes, or the
/// path as written if the file binds no such name.
pub(crate) fn resolutions(path: &Path, named: &[Path]) -> Vec<Vec<String>> {
    resolved(&path.segments, path.at, named, 4)
}

fn resolved(segments: &[String], at: usize, named: &[Path], depth: u8) -> Vec<Vec<String>> {
    let Some((first, rest)) = segments.split_first() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    if depth > 0 {
        for binding in named {
            let binds = matches!(binding.how, How::Bound { .. })
                && binding.bound.as_deref() == Some(first.as_str())
                && binding.at != at
                && binding.segments.as_slice() != [first.clone()];
            if binds {
                let mut whole = binding.segments.clone();
                whole.extend(rest.iter().cloned());
                found.extend(resolved(&whole, binding.at, named, depth - 1));
            }
        }
    }
    if found.is_empty() {
        found.push(segments.to_vec());
    }
    found
}

/// Returns, for each token, whether it is test code: inside a module under
/// `#[cfg(test)]` or `#[cfg(all(test, …))]`. Such code is compiled only in
/// test builds.
pub(crate) fn test_code(tokens: &[Lexed]) -> Vec<bool> {
    let mut test = vec![false; tokens.len()];
    let mut at = 0;
    while at < tokens.len() {
        let attribute = tokens[at].is('#') && tokens.get(at + 1).is_some_and(|open| open.is('['));
        if !attribute {
            at += 1;
            continue;
        }
        let end = closing(tokens, at + 1, '[', ']');
        if !only_in_tests(&tokens[at + 2..end.min(tokens.len())]) {
            at += 1;
            continue;
        }
        // Skip the attributes that follow, to reach the item.
        let mut item = end + 1;
        while tokens.get(item).is_some_and(|hash| hash.is('#'))
            && tokens.get(item + 1).is_some_and(|open| open.is('['))
        {
            item = closing(tokens, item + 1, '[', ']') + 1;
        }
        if tokens.get(item).and_then(Lexed::ident) == Some("pub") {
            item += 1;
            if tokens.get(item).is_some_and(|open| open.is('(')) {
                item = closing(tokens, item, '(', ')') + 1;
            }
        }
        let module = tokens.get(item).and_then(Lexed::ident) == Some("mod")
            && tokens.get(item + 2).is_some_and(|open| open.is('{'));
        if module {
            let end = closing(tokens, item + 2, '{', '}');
            for inside in &mut test[at..end.min(tokens.len())] {
                *inside = true;
            }
            at = end;
        } else {
            at += 1;
        }
    }
    test
}

/// Returns whether `attribute`, the tokens inside an attribute's brackets,
/// is a `cfg` that holds only when `test` does: `cfg(test)`, or
/// `cfg(all(…))` with `test` among its predicates.
fn only_in_tests(attribute: &[Lexed]) -> bool {
    let word = |at: usize| attribute.get(at).and_then(Lexed::ident);
    let is = |at: usize, c: char| attribute.get(at).is_some_and(|lexed| lexed.is(c));
    if !(word(0) == Some("cfg") && is(1, '(')) {
        return false;
    }
    if word(2) == Some("test") && is(3, ')') {
        return attribute.len() == 4;
    }
    if !(word(2) == Some("all") && is(3, '(')) {
        return false;
    }
    // Look at each predicate of `all` at the top level for `test` itself.
    let mut depth = 0_usize;
    for at in 4..attribute.len() {
        if is(at, '(') {
            depth += 1;
        } else if is(at, ')') {
            if depth == 0 {
                return false;
            }
            depth -= 1;
        } else if depth == 0
            && word(at) == Some("test")
            && (is(at - 1, '(') || is(at - 1, ','))
            && (is(at + 1, ',') || is(at + 1, ')'))
        {
            return true;
        }
    }
    false
}

/// An attribute: the tokens between its brackets, and the line it starts
/// on.
pub(crate) struct Attribute<'a> {
    pub(crate) inside: &'a [Lexed],
    pub(crate) line: usize,
}

impl Attribute<'_> {
    /// Returns the words of the attribute, with each path joined into one
    /// word, such as `clippy::style`, however it was spaced.
    pub(crate) fn words(&self) -> Vec<String> {
        let mut words: Vec<String> = Vec::new();
        // Whether the previous token was a name, and whether it was `::`.
        let (mut named, mut joined) = (false, false);
        for lexed in self.inside {
            match &lexed.token {
                Token::Ident(name) => match words.last_mut() {
                    Some(last) if joined => last.push_str(name),
                    _ => words.push(name.clone()),
                },
                Token::Sep => match words.last_mut() {
                    Some(last) if named => last.push_str("::"),
                    // A path that starts with `::` begins a new word.
                    _ => words.push(String::new()),
                },
                _ => {}
            }
            named = matches!(lexed.token, Token::Ident(_));
            joined = lexed.token == Token::Sep;
        }
        words
    }
}

/// Returns every attribute in `tokens`, outer and inner: `#[…]` and
/// `#![…]`.
pub(crate) fn attributes(tokens: &[Lexed]) -> Vec<Attribute<'_>> {
    let mut found = Vec::new();
    for (at, lexed) in tokens.iter().enumerate() {
        if !lexed.is('#') {
            continue;
        }
        let mut open = at + 1;
        if tokens.get(open).is_some_and(|bang| bang.is('!')) {
            open += 1;
        }
        if !tokens.get(open).is_some_and(|bracket| bracket.is('[')) {
            continue;
        }
        let end = closing(tokens, open, '[', ']');
        found.push(Attribute {
            inside: &tokens[open + 1..end],
            line: lexed.line,
        });
    }
    found
}

/// Returns where the group that `open` opens at `at` closes, or the end of
/// the tokens if it does not.
pub(crate) fn closing(tokens: &[Lexed], at: usize, open: char, close: char) -> usize {
    let mut depth = 0;
    for (index, lexed) in tokens.iter().enumerate().skip(at) {
        if lexed.is(open) {
            depth += 1;
        } else if lexed.is(close) {
            depth -= 1;
            if depth == 0 {
                return index;
            }
        }
    }
    tokens.len()
}

#[cfg(test)]
mod tests {
    use super::{How, Token, attributes, paths, tokens};

    fn named(text: &str) -> Vec<(String, How)> {
        paths(&tokens(text))
            .into_iter()
            .map(|path| (path.segments.join("::"), path.how))
            .collect()
    }

    #[test]
    fn comments_whitespace_and_literals_are_not_code() {
        let read = tokens(
            "a /* b /* c */ d */ :: e // f\n\"g::h\" r#\"i \" j\"# 'k' '\\'' 'l m b'x' r#type 1.5",
        );
        let idents: Vec<&str> = read.iter().filter_map(super::Lexed::ident).collect();
        assert_eq!(idents, ["a", "e", "m", "type"]);
        let texts: Vec<&Token> = read
            .iter()
            .map(|lexed| &lexed.token)
            .filter(|token| matches!(token, Token::Text(_)))
            .collect();
        assert_eq!(
            texts,
            [
                &Token::Text("g::h".to_owned()),
                &Token::Text("i \" j".to_owned())
            ]
        );
        assert_eq!(read.last().map(|lexed| lexed.line), Some(2));
    }

    #[test]
    fn a_path_is_read_whole_however_it_is_written() {
        let inline = How::Inline;
        let bound = How::Bound { renamed: false };
        let renamed = How::Bound { renamed: true };
        for (text, expected) in [
            (
                "let s = ::std::net::TcpStream::connect(a);",
                vec![("std::net::TcpStream::connect", inline)],
            ),
            (
                "std :: /* x */ net\n::TcpStream",
                vec![("std::net::TcpStream", inline)],
            ),
            (
                "use std::{io, net::{self, TcpStream as T}, os::unix::net::*};",
                vec![
                    ("std::io", bound),
                    ("std::net", bound),
                    ("std::net::TcpStream", renamed),
                    ("std::os::unix::net", How::Glob),
                ],
            ),
            ("pub(crate) use ::tokio as t;", vec![("tokio", renamed)]),
            ("extern crate socket2 as s;", vec![("socket2", renamed)]),
            ("extern crate mio;", vec![("mio", bound)]),
            (
                "use std::net::ToSocketAddrs as _;",
                vec![("std::net::ToSocketAddrs", renamed)],
            ),
            (
                "fn f() -> impl Sized + use<'a, T> { x::y }",
                vec![("x::y", inline)],
            ),
            (
                "// use std::net::TcpStream;\nlet s = \"std::net::TcpStream\";",
                vec![],
            ),
        ] {
            let expected: Vec<(String, How)> = expected
                .into_iter()
                .map(|(path, how)| (path.to_owned(), how))
                .collect();
            assert_eq!(named(text), expected, "{text}");
        }
    }

    #[test]
    fn only_a_module_of_tests_is_test_code() {
        let inside = |text: &str| {
            let read = tokens(text);
            let test = super::test_code(&read);
            read.iter()
                .zip(test)
                .filter(|(lexed, test)| *test && lexed.ident() == Some("marked"))
                .count()
        };
        for tests in [
            "#[cfg(test)]\nmod tests { fn marked() {} }",
            "#[cfg(test)] #[allow(dead_code)] pub(crate) mod tests { mod deeper { fn marked() {} } }",
            "#[cfg(all(test, unix))]\nmod tests { fn marked() {} }",
            "#[cfg(all(unix, test))]\nmod tests { fn marked() {} }",
            "#[cfg( /* only */ test)]\nmod tests { fn marked() {} }",
        ] {
            assert_eq!(inside(tests), 1, "{tests}");
        }
        for shipped in [
            "mod tests { fn marked() {} }",
            "#[cfg(not(test))]\nmod tests { fn marked() {} }",
            "#[cfg(any(test, unix))]\nmod tests { fn marked() {} }",
            "#[cfg(all(unix, not(test)))]\nmod tests { fn marked() {} }",
            "#[cfg(all(unix, any(test, windows)))]\nmod tests { fn marked() {} }",
            "#[cfg(test)]\nfn helper() {}\nfn marked() {}",
            "#[cfg(test)]\nmod tests {}\nfn marked() {}",
            "#[cfg(test)]\nmod tests;\nfn marked() {}",
            "#[cfg_attr(test, allow(dead_code))]\nmod tests { fn marked() {} }",
        ] {
            assert_eq!(inside(shipped), 0, "{shipped}");
        }
    }

    #[test]
    fn a_path_is_resolved_through_the_names_the_file_binds() {
        let all = |text: &str| -> Vec<Vec<String>> {
            let read = tokens(text);
            let named = paths(&read);
            named
                .iter()
                .filter(|path| path.how == How::Inline)
                .flat_map(|path| super::resolutions(path, &named))
                .map(|resolved| vec![resolved.join("::")])
                .collect()
        };
        assert_eq!(
            all("use std::net::TcpStream as Plain;\nPlain::connect(a);"),
            [["std::net::TcpStream::connect"]]
        );
        assert_eq!(
            all("use std::env as e;\nuse e::var_os as read;\nfn f() { e::var(a); }"),
            [["std::env::var"]]
        );
        assert_eq!(
            all(
                "use crate::direct;\nfn f() { use std::net::TcpStream as direct; direct::connect(a) }"
            ),
            [["crate::direct::connect"], ["std::net::TcpStream::connect"]]
        );
        assert_eq!(all("unbound::connect(a);"), [["unbound::connect"]]);
        let exported: Vec<bool> = paths(&tokens(
            "pub use a::b;\npub(crate) use c::{d, e as f};\npub(in crate::g) use h::i;\nuse j::k;",
        ))
        .iter()
        .map(|path| path.exported)
        .collect();
        // The path in `pub(in …)` is found too, as a path written out in
        // full that is not exported.
        assert_eq!(exported, [true, true, true, false, true, false]);
    }

    #[test]
    fn an_attributes_words_are_read_past_comments_and_spaces() {
        let read = tokens(
            "#[expect(clippy::/**/style, reason = \"clippy::all\")]\n#![allow(clippy :: all)] fn f() {}",
        );
        let found = attributes(&read);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].words(), ["expect", "clippy::style", "reason"]);
        assert_eq!(found[1].words(), ["allow", "clippy::all"]);
        let rooted = tokens("#[allow(::clippy::style)]");
        assert_eq!(attributes(&rooted)[0].words(), ["allow", "clippy::style"]);
        assert_eq!((found[0].line, found[1].line), (1, 2));
    }
}
