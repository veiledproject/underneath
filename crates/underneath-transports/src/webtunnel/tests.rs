//! A client against a web server of the tests' own, over a stream in
//! memory.

use rustls::version::{TLS12, TLS13};
use tokio::io::duplex;

use super::*;
use crate::site::Site;

const SWITCHED: &str = "HTTP/1.1 101 Switching Protocols\r\n\
                        Connection: upgrade\r\nUpgrade: websocket\r\n\r\n";

/// Answers one connection with `answer`. Returns the request, and the
/// connection after it has sent back what it read next.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    site: &Site,
    stream: S,
    version: &'static rustls::SupportedProtocolVersion,
    answer: &[u8],
) -> Option<String> {
    let mut stream = site.accept(stream, version).await?;
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await.ok()?);
    }
    stream.write_all(answer).await.ok()?;
    stream.flush().await.ok()?;
    // An answer cut short is all this server says.
    if !answer.windows(4).any(|end| end == b"\r\n\r\n") {
        return None;
    }
    let mut said = [0; 5];
    if stream.read_exact(&mut said).await.is_ok() {
        stream.write_all(&said).await.ok()?;
        stream.flush().await.ok()?;
    }
    Some(String::from_utf8(request).unwrap())
}

fn bridge(parameters: &[(&str, &str)]) -> Bridge {
    Bridge::read(parameters.iter().copied()).unwrap_or_else(|mistake| panic!("{mistake}"))
}

const URL: (&str, &str) = ("url", "https://bridge.example/a/secret");

/// Connects to `site` through `bridge` and returns the request the server
/// got with what the client had back, or the client's error.
async fn tried(
    site: &Site,
    bridge: Bridge,
    version: &'static rustls::SupportedProtocolVersion,
    answer: &[u8],
) -> Result<(String, Vec<u8>)> {
    let (ours, theirs) = duplex(4096);
    let client = async {
        let mut stream = shake_hands_trusting(bridge, site.roots.clone(), ours).await?;
        stream.write_all(b"hello").await?;
        stream.flush().await?;
        let mut back = Vec::new();
        while !back.ends_with(b"hello") {
            back.push(stream.read_u8().await?);
        }
        Ok::<_, Error>(back)
    };
    let (request, back) = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        tokio::join!(serve(site, theirs, version, answer), client)
    })
    .await
    .expect("neither waits for the other");
    Ok((request.unwrap_or_default(), back?))
}

#[tokio::test]
async fn a_bridge_is_asked_as_the_official_client_asks_and_then_carries_bytes() {
    let site = Site::new("bridge.example", 2020..2120);
    for version in [&TLS12, &TLS13] {
        let (request, back) = tried(&site, bridge(&[URL]), version, SWITCHED.as_bytes())
            .await
            .unwrap();
        assert_eq!(
            request,
            "GET /a/secret HTTP/1.1\r\nHost: bridge.example\r\n\
             User-Agent: Go-http-client/1.1\r\nConnection: upgrade\r\n\
             Upgrade: websocket\r\n\r\n"
        );
        assert_eq!(back, b"hello");
    }
}

/// What a bridge sends at once after its answer is carried, not lost.
#[tokio::test]
async fn bytes_right_after_the_answer_are_kept() {
    let site = Site::new("bridge.example", 2020..2120);
    let answer = format!("{SWITCHED}first");
    let (_, back) = tried(&site, bridge(&[URL]), &TLS13, answer.as_bytes())
        .await
        .unwrap();
    assert_eq!(back, b"firsthello");
}

#[tokio::test]
async fn a_server_is_known_by_its_certificate_or_by_the_hash_in_the_line() {
    let site = Site::new("bridge.example", 2020..2120);
    let other = Site::new("other.example", 2020..2120);
    let old = Site::new("bridge.example", 2000..2001);
    let answer = SWITCHED.as_bytes();

    // Of another name, of an unknown authority, and out of date. None of
    // the errors says a name.
    let mut stranger = Site::new("bridge.example", 2020..2120);
    stranger.roots = site.roots.clone();
    for (site, says) in [
        (&other, "has another certificate"),
        (&stranger, "has another certificate"),
        (&old, "is not valid at this time"),
    ] {
        let error = tried(site, bridge(&[URL]), &TLS13, answer)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().contains(says), "{error}");
        assert!(!format!("{error:?}").contains(".example"), "{error:?}");
    }

    // A server asked for by another name than the address has.
    let (request, _) = tried(
        &other,
        bridge(&[URL, ("servername", "other.example")]),
        &TLS13,
        answer,
    )
    .await
    .unwrap();
    assert!(request.contains("\r\nHost: other.example\r\n"), "{request}");

    // The hash alone decides, whatever else is wrong with the certificate.
    for version in [&TLS12, &TLS13] {
        for (site, hash, accepted) in [
            (&old, old.hash(), true),
            (&stranger, stranger.hash(), true),
            (&site, other.hash(), false),
        ] {
            let mut bridge = bridge(&[URL]);
            bridge.pinned = Some(hash);
            let tried = tried(site, bridge, version, answer).await;
            assert_eq!(tried.is_ok(), accepted);
        }
    }
}

#[tokio::test]
async fn an_answer_that_does_not_switch_is_refused() {
    let site = Site::new("bridge.example", 2020..2120);
    let endless = "x".repeat(LONGEST_ANSWER * 2);
    for answer in [
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\n\r\n",
        "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n",
        "HTTP/1.0 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        "\r\n\r\n",
        &endless,
    ] {
        let error = tried(&site, bridge(&[URL]), &TLS13, answer.as_bytes())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{answer:.60}");
        assert!(error.to_string().contains("as a website"), "{error}");
    }
    // Names and words in any case, among others.
    let answer = "HTTP/1.1 101 Switching\r\nServer: nginx\r\nCONNECTION: keep-alive, Upgrade\r\n\
                  upgrade: WebSocket\r\n\r\n";
    tried(&site, bridge(&[URL]), &TLS13, answer.as_bytes())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_server_that_ends_the_connection_or_speaks_no_tls_is_refused() {
    let site = Site::new("bridge.example", 2020..2120);
    let roots = || site.roots.clone();
    let (ours, theirs) = duplex(4096);
    drop(theirs);
    let error = shake_hands_trusting(bridge(&[URL]), roots(), ours)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::ConnectionRefused | ErrorKind::BrokenPipe
        ),
        "{error:?}"
    );

    let (ours, mut theirs) = duplex(4096);
    theirs.write_all(b"SSH-2.0-server\r\n").await.unwrap();
    let error = shake_hands_trusting(bridge(&[URL]), roots(), ours)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::InvalidData, "{error:?}");

    // The end of the connection after TLS, before an answer.
    let error = tried(&site, bridge(&[URL]), &TLS13, b"HTTP/1.1 101")
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error:?}");
}

#[test]
fn a_line_is_read_with_what_it_leaves_out() {
    for (url, host, path) in [
        ("https://bridge.example/a/b", "bridge.example", "/a/b"),
        ("HTTPS://bridge.example", "bridge.example", "/"),
        (
            "https://bridge.example:8443/a?b=c#d",
            "bridge.example",
            "/a",
        ),
        ("https://bridge.example?b", "bridge.example", "/"),
        ("https://192.0.2.7/a%20b", "192.0.2.7", "/a%20b"),
        (
            r"https://bridge.example/a|b\~",
            "bridge.example",
            "/a%7Cb%5C~",
        ),
        ("https://[2001:db8::7]:443/a", "[2001:db8::7]", "/a"),
    ] {
        let read = bridge(&[
            ("ver", "0.0.7"),
            ("url", url),
            ("url", "https://later.example/"),
        ]);
        assert_eq!((&*read.host, &*read.path), (host, path), "{url}");
        assert!(read.pinned.is_none());
    }
    let hash = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    let pinned = bridge(&[URL, ("cert", hash)]).pinned.unwrap();
    assert!(pinned.iter().copied().eq(0..32));
}

#[test]
fn a_line_that_cannot_be_used_is_refused_without_its_secret() {
    for (parameters, says) in [
        (&[("ver", "0.0.7")][..], "has no url"),
        (&[("url", "")], "not an https address"),
        (&[("url", "bridge.example/a")], "not an https address"),
        (
            &[("url", "http://bridge.example/a")],
            "not an https address",
        ),
        (&[("url", "https:///a")], "not an https address"),
        (
            &[("url", "https://bridge.example:/a")],
            "not an https address",
        ),
        (
            &[("url", "https://bridge.example:x/a")],
            "not an https address",
        ),
        (&[("url", "https://[2001:db8::7/a")], "not an https address"),
        (
            &[("url", "https://bridge.example/a b")],
            "not an https address",
        ),
        (
            &[("url", "https://bridge.example/a\r\nHost: b")],
            "not an https address",
        ),
        (
            &[("url", "https://bridge.example/a%zz")],
            "not an https address",
        ),
        (
            &[("url", "https://bridge.example/a%2")],
            "not an https address",
        ),
        (&[("url", "https://user@bridge.example/a")], "is not one"),
        (&[URL, ("servername", "")], "is not one"),
        (&[URL, ("servername", "a b\r\n")], "is not one"),
        (&[URL, ("cert", "")], "cannot be read"),
        (&[URL, ("cert", "AAECAwQ=")], "cannot be read"),
    ] {
        let mistake = Bridge::read(parameters.iter().copied()).err().unwrap();
        assert!(mistake.contains(says), "{parameters:?}: {mistake}");
        assert!(!mistake.contains("example"));
    }
}

/// Whatever a server sends for an answer, it is judged and never trusted.
#[test]
fn random_and_changed_answers_are_judged_without_a_panic() {
    let mut bytes = [0_u8; 64];
    for round in 0..20_000_usize {
        aws_lc_rs::rand::fill(&mut bytes).unwrap();
        assert!(!switched(&bytes));
        // The bridge's own answer with one byte changed and cut short.
        let mut answer = SWITCHED.as_bytes().to_vec();
        let place = round % answer.len();
        answer[place] = bytes[0];
        answer.truncate(usize::from(bytes[1]));
        let _ = switched(&answer);
    }
}
