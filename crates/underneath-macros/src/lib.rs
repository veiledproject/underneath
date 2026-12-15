//! The `#[main]` and `#[test]` attributes of Underneath, which run an
//! `async fn` on its runtime.
//!
//! Use them through Underneath, as `#[underneath::main]` and
//! `#[underneath::test]`. The code they write names only Underneath's
//! paths, and the standard library's `#[test]`. A crate that depends on
//! Underneath under another name gives its path with `crate = "path"`.

#![forbid(unsafe_code)]

use proc_macro::{Delimiter, Group, Ident, Punct, Spacing, Span, TokenStream, TokenTree};

/// Runs `async fn main` on a multi-threaded runtime.
///
/// The function becomes a `fn main` with the same return type, which
/// builds an `underneath::runtime::Runtime` and blocks on the body.
///
/// ```ignore
/// #[underneath::main]
/// async fn main() -> std::io::Result<()> {
///     Ok(())
/// }
/// ```
///
/// A function that is not `async` fails to compile. The function panics
/// before its body runs if the runtime cannot be built, as when the system
/// refuses a thread. A program that wants to handle that error builds a
/// [`Runtime`] with its `Builder` instead, which returns the errors it can
/// and panics, as tokio's does, in the cases its documentation lists.
///
/// It takes one optional argument, `crate = "path"`, the path to
/// Underneath where a crate depends on it under another name.
///
/// [`Runtime`]: https://docs.rs/underneath/latest/underneath/runtime/struct.Runtime.html
#[proc_macro_attribute]
pub fn main(args: TokenStream, item: TokenStream) -> TokenStream {
    expand(&args, item, Flavor::Main)
}

/// Runs an `async fn` test on a current-thread runtime.
///
/// The function becomes a `#[test]` function with the same return type,
/// which builds a current-thread `underneath::runtime::Runtime` of its own
/// and blocks on the body.
///
/// ```ignore
/// #[underneath::test]
/// async fn version_is_set() {
///     assert!(!underneath::VERSION.is_empty());
/// }
/// ```
///
/// A function that is not `async` fails to compile. The test panics
/// before its body runs if the runtime cannot be built. It takes the same
/// optional argument as `#[main]`, `crate = "path"`.
#[proc_macro_attribute]
pub fn test(args: TokenStream, item: TokenStream) -> TokenStream {
    expand(&args, item, Flavor::Test)
}

/// Which attribute is expanded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flavor {
    Main,
    Test,
}

impl Flavor {
    fn name(self) -> &'static str {
        match self {
            Flavor::Main => "main",
            Flavor::Test => "test",
        }
    }

    fn builder(self) -> &'static str {
        match self {
            Flavor::Main => "new_multi_thread",
            Flavor::Test => "new_current_thread",
        }
    }
}

/// Rewrites `item`, an `async fn`, into a function that blocks on its body,
/// or returns `item` with a compile error that says why it cannot. An
/// argument to the attribute other than `crate = "path"` is refused with an
/// error of its own.
fn expand(args: &TokenStream, item: TokenStream, flavor: Flavor) -> TokenStream {
    let path = match crate_path(args) {
        Ok(path) => path,
        Err((span, message)) => {
            let mut out = item;
            out.extend(compile_error(
                span,
                &format!("`#[underneath::{}]` {message}", flavor.name()),
            ));
            return out;
        }
    };
    match rewrite(item.clone(), flavor, &path) {
        Ok(rewritten) => rewritten,
        Err((span, message)) => {
            // The item is kept, so the error is the only one reported, and
            // not one about a missing `main` as well.
            let mut out = item;
            out.extend(compile_error(span, &message));
            out
        }
    }
}

/// Returns the path to Underneath that the attribute's arguments give:
/// `::underneath` with none, or the path of `crate = "path"`.
fn crate_path(args: &TokenStream) -> Result<String, (Span, String)> {
    let tokens: Vec<TokenTree> = args.clone().into_iter().collect();
    let refused = |span: Span| Err((span, "takes no argument but `crate = \"path\"`".to_owned()));
    match tokens.as_slice() {
        [] => Ok("::underneath".to_owned()),
        [
            TokenTree::Ident(key),
            TokenTree::Punct(equals),
            TokenTree::Literal(value),
        ] if key.to_string() == "crate" && equals.as_char() == '=' => {
            let written = value.to_string();
            let Some(path) = written
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
            else {
                return refused(value.span());
            };
            // A path, and nothing that is not one: segments of letters,
            // digits and `_`, joined by `::`, perhaps after a leading `::`.
            let segments = path.strip_prefix("::").unwrap_or(path);
            let is_path = !segments.is_empty()
                && segments.split("::").all(|segment| {
                    segment
                        .chars()
                        .next()
                        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
                        && segment
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                });
            if is_path {
                Ok(path.to_owned())
            } else {
                refused(value.span())
            }
        }
        [first, ..] => refused(first.span()),
    }
}

/// Returns the rewritten function, or where and why it cannot be.
fn rewrite(item: TokenStream, flavor: Flavor, path: &str) -> Result<TokenStream, (Span, String)> {
    let name = flavor.name();
    let mut tokens: Vec<TokenTree> = item.into_iter().collect();
    let Some(at_fn) = tokens.iter().position(|token| is_ident(token, "fn")) else {
        return Err((
            Span::call_site(),
            format!("`#[underneath::{name}]` applies to a function"),
        ));
    };
    let Some(TokenTree::Group(body)) = tokens.pop() else {
        return Err((
            Span::call_site(),
            format!("`#[underneath::{name}]` applies to a function with a body"),
        ));
    };
    if body.delimiter() != Delimiter::Brace {
        return Err((
            body.span(),
            format!("`#[underneath::{name}]` applies to a function with a body"),
        ));
    }
    let Some(at_async) = tokens[..at_fn]
        .iter()
        .position(|token| is_ident(token, "async"))
    else {
        return Err((
            tokens[at_fn].span(),
            "the `async` keyword is missing from the function declaration".to_owned(),
        ));
    };
    tokens.remove(at_async);
    let at_fn = at_fn - 1;

    let signature = &tokens[at_fn..];
    let arguments = parameters(signature).and_then(|at| match &signature[at] {
        TokenTree::Group(group) => Some(group),
        _ => None,
    });
    if flavor == Flavor::Main
        && let Some(arguments) = arguments
        && !arguments.stream().is_empty()
    {
        return Err((
            arguments.span(),
            "the main function cannot accept arguments".to_owned(),
        ));
    }
    let output = output_type(signature);

    let mut out = TokenStream::new();
    if flavor == Flavor::Test {
        out.extend(parsed("#[::core::prelude::v1::test]"));
    }
    out.extend(tokens);

    // A name of its own, which no constant in the caller's scope has.
    let mut inner = parsed("let __underneath_body = async");
    inner.extend([TokenTree::Group(body)]);
    inner.extend(parsed(";"));
    // Checks the body's output against the declared return type, which
    // also tells the compiler what `?` in the body converts its errors to.
    // A type that names `impl` cannot be written there.
    if let Some(output) = output.filter(|output| !names_impl(output)) {
        let mut check = parsed("let _: &dyn ::core::future::Future<Output =");
        check.extend(output);
        check.extend(parsed("> = &__underneath_body;"));
        inner.extend(parsed("if false"));
        inner.extend([TokenTree::Group(Group::new(Delimiter::Brace, check))]);
    }
    inner.extend(parsed(&format!(
        "{path}::runtime::Builder::{}()\
             .build()\
             .unwrap_or_else(|error| ::core::panic!(\"could not build the runtime: {{}}\", error))\
             .block_on(__underneath_body)",
        flavor.builder()
    )));
    out.extend([TokenTree::Group(Group::new(Delimiter::Brace, inner))]);
    Ok(out)
}

/// Returns the position of a signature's parameters: the first
/// parenthesized group outside the generic parameters.
fn parameters(signature: &[TokenTree]) -> Option<usize> {
    let mut angles = 0_usize;
    let mut arrow = false;
    for (at, token) in signature.iter().enumerate() {
        match token {
            TokenTree::Punct(punct) if punct.as_char() == '<' => angles += 1,
            // The `>` of `->`, as in a generic `Fn() -> T`, closes nothing.
            TokenTree::Punct(punct) if punct.as_char() == '>' && !arrow => {
                angles = angles.saturating_sub(1);
            }
            TokenTree::Group(group)
                if angles == 0 && group.delimiter() == Delimiter::Parenthesis =>
            {
                return Some(at);
            }
            _ => {}
        }
        arrow = matches!(token, TokenTree::Punct(punct)
            if punct.as_char() == '-' && punct.spacing() == Spacing::Joint);
    }
    None
}

/// Returns the declared return type of a signature, which runs from the
/// `->` after its parameters to its `where` clause or its end.
fn output_type(signature: &[TokenTree]) -> Option<TokenStream> {
    let rest = &signature[parameters(signature)? + 1..];
    let arrow = matches!(
        (rest.first(), rest.get(1)),
        (Some(TokenTree::Punct(dash)), Some(TokenTree::Punct(close)))
            if dash.as_char() == '-' && close.as_char() == '>'
    );
    if !arrow {
        return None;
    }
    Some(
        rest[2..]
            .iter()
            .take_while(|token| !is_ident(token, "where"))
            .cloned()
            .collect(),
    )
}

/// Returns whether a type names `impl` anywhere in it.
fn names_impl(output: &TokenStream) -> bool {
    output.clone().into_iter().any(|token| match token {
        TokenTree::Ident(ident) => ident.to_string() == "impl",
        TokenTree::Group(group) => names_impl(&group.stream()),
        _ => false,
    })
}

fn is_ident(token: &TokenTree, name: &str) -> bool {
    matches!(token, TokenTree::Ident(ident) if ident.to_string() == name)
}

/// Returns `code`, written by this crate, as tokens.
fn parsed(code: &str) -> TokenStream {
    // The code is this crate's own and always parses; an empty stream would
    // show up as a compile error in the expanded function.
    code.parse().unwrap_or_default()
}

/// Returns `::core::compile_error!("message")`, reported at `span`.
fn compile_error(span: Span, message: &str) -> TokenStream {
    let mut path = TokenStream::new();
    for name in ["core", "compile_error"] {
        let mut colons = Punct::new(':', Spacing::Joint);
        colons.set_span(span);
        let mut second = Punct::new(':', Spacing::Alone);
        second.set_span(span);
        path.extend([TokenTree::Punct(colons), TokenTree::Punct(second)]);
        path.extend([TokenTree::Ident(Ident::new(name, span))]);
    }
    let mut bang = Punct::new('!', Spacing::Alone);
    bang.set_span(span);
    let mut literal = proc_macro::Literal::string(message);
    literal.set_span(span);
    let mut arguments = Group::new(
        Delimiter::Parenthesis,
        TokenStream::from(TokenTree::Literal(literal)),
    );
    arguments.set_span(span);
    let mut semicolon = Punct::new(';', Spacing::Alone);
    semicolon.set_span(span);
    path.extend([
        TokenTree::Punct(bang),
        TokenTree::Group(arguments),
        TokenTree::Punct(semicolon),
    ]);
    path
}
