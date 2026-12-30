//! A client against a bridge of the tests' own, over a stream in memory.

use tokio::io::duplex;
use zeroize::Zeroizing;

use super::*;

const SECRET: [u8; 32] = [0x42; 32];
const NODE: [u8; 20] = [0x17; 20];
const SEED: [u8; 24] = [0x99; 24];

fn identity() -> Identity {
    Identity {
        node: NODE,
        key: curve25519_dalek::MontgomeryPoint::mul_base_clamped(SECRET).to_bytes(),
    }
}

fn bridge(pace: Pace) -> Bridge {
    Bridge {
        identity: identity(),
        pace,
    }
}

/// Answers a client as a bridge does whose clock is `ahead` hours ahead.
/// Returns the connection after the handshake.
async fn answer<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, ahead: u64) -> Option<Shaped<S>> {
    let identity = identity();
    let code = identity.code();
    let mut request = Vec::new();
    let hour = (handshake::hour().parse::<u64>().unwrap() + ahead).to_string();
    loop {
        if stream.read_buf(&mut request).await.unwrap() == 0 {
            return None;
        }
        // A client sends nothing after its request, so it ends the bytes.
        let marked = request.len().saturating_sub(16);
        if handshake::coded(&code, &request[..marked], &hour, &request[marked..]) {
            break;
        }
        if request.len() >= 8192 {
            return None;
        }
    }
    let client = keys::public_from(request[..32].try_into().unwrap());
    let keys = Keys::generate().unwrap();
    let shared = [
        handshake::agree(&keys.secret, &client).unwrap(),
        handshake::agree(&Zeroizing::new(SECRET), &client).unwrap(),
    ];
    let (material, proof) = handshake::derive(&shared, &identity, &client, &keys.public).unwrap();
    let mut answer = [&keys.representative[..], &proof, &[0xaa; 333]].concat();
    handshake::end(&mut answer, &keys.representative, &code, &hour);
    let material = Material {
        from_bridge: material.to_bridge,
        to_bridge: material.from_bridge,
    };
    let mut sending = Shaped::new(stream, &material, Pace::AtOnce, BytesMut::new()).unwrap();
    sending.sealed.extend_from_slice(&answer);
    sending
        .sealer
        .seal(frame::SHAPE, &SEED, 0, &mut sending.sealed)
        .unwrap();
    // It fails if the client has gone.
    sending.flush().await.ok()?;
    Some(sending)
}

async fn connected(
    pace: Pace,
    room: usize,
) -> (
    Shaped<tokio::io::DuplexStream>,
    Shaped<tokio::io::DuplexStream>,
) {
    let (near, far) = duplex(room);
    let (client, bridge) = tokio::join!(
        shake_hands(bridge(pace), Keys::generate().unwrap(), near),
        answer(far, 0)
    );
    (client.unwrap(), bridge.unwrap())
}

/// Data crosses in both directions, whole and in order, at every pace and
/// however the connection cuts it.
#[tokio::test(start_paused = true)]
async fn data_crosses_whole_at_every_pace() {
    for pace in [Pace::AtOnce, Pace::Paused, Pace::Shaped] {
        // The least room holds the frame with the bridge's seed, which it
        // sends whether or not the client reads.
        for room in [45, 1448, 1 << 20] {
            let (client, bridge) = connected(pace, room).await;
            let data: Vec<u8> = (0..50_000_u32)
                .map(|n| n.to_le_bytes()[usize::from(n % 2 == 1)])
                .collect();
            let (mut client_reads, mut client_writes) = tokio::io::split(client);
            let (mut bridge_reads, mut bridge_writes) = tokio::io::split(bridge);
            let upstream = async {
                client_writes.write_all(&data).await.unwrap();
                client_writes.shutdown().await.unwrap();
            };
            let downstream = async {
                bridge_writes.write_all(&data).await.unwrap();
                bridge_writes.shutdown().await.unwrap();
            };
            let (mut up, mut down) = (Vec::new(), Vec::new());
            let ((), (), read_up, read_down) = tokio::join!(
                upstream,
                downstream,
                bridge_reads.read_to_end(&mut up),
                client_reads.read_to_end(&mut down)
            );
            read_up.unwrap();
            read_down.unwrap();
            assert!(up == data && down == data, "{pace:?} {room}");
        }
    }
}

/// The pauses take as long as they were picked to be, though a timer counts in
/// whole milliseconds.
#[tokio::test(start_paused = true)]
async fn late_timers_do_not_add_to_the_pauses() {
    let (mut client, _bridge) = connected(Pace::Paused, 1 << 20).await;
    let alone = |most, values: std::ops::Range<u16>| {
        (0..=255)
            .map(|seed| Distribution::new(&[seed; 24], most))
            .find(|one| (0..100).all(|_| values.contains(&one.pick().unwrap())))
            .unwrap()
    };
    // 0.4 ms each: a distribution whose one value is 4.
    client.pauses = alone(5, 4..5);
    // Padded to less than it holds already, a frame would take two writes, and
    // so two pauses.
    client.lengths = alone(frame::LONGEST, 100..frame::LONGEST);
    let began = Instant::now();
    for _ in 0..200 {
        client.write_all(&[7]).await.unwrap();
        client.flush().await.unwrap();
    }
    let took = began.elapsed();
    assert!(took < Duration::from_millis(100), "{took:?}");
}

/// Several buffers written at once go out as one, as far as one write
/// holds, with one padding after them.
#[tokio::test]
async fn buffers_written_at_once_share_their_padding() {
    let (mut client, mut bridge) = connected(Pace::AtOnce, 1 << 20).await;
    let parts: [&[u8]; 4] = [b"some", b"", b" data", b"!"];
    let parts = parts.map(std::io::IoSlice::new);
    assert_eq!(client.write_vectored(&parts).await.unwrap(), 10);
    let mut read = [0; 20];
    assert_eq!(bridge.read(&mut read).await.unwrap(), 10);
    assert_eq!(&read[..10], b"some data!");

    let (one, two) = (vec![1; BURST - 1], vec![2; 9]);
    let parts = [&one, &two].map(|part| std::io::IoSlice::new(part));
    assert_eq!(client.write_vectored(&parts).await.unwrap(), BURST);
    assert_eq!(client.write_vectored(&[]).await.unwrap(), 0);
    let mut read = vec![0; BURST];
    bridge.read_exact(&mut read).await.unwrap();
    assert_eq!(read[..BURST - 1], one);
    assert_eq!(read[BURST - 1], 2);
}

/// The client takes the lengths of the bridge's seed, and only the first
/// seed.
#[tokio::test]
async fn the_first_seed_is_taken() {
    let (mut client, mut bridge) = connected(Pace::AtOnce, 1 << 20).await;
    let mut frames = BytesMut::new();
    for seed in [&[1; 24][..], &[2; 5], b""] {
        bridge
            .sealer
            .seal(frame::SHAPE, seed, 0, &mut frames)
            .unwrap();
    }
    // A type that is not known is passed over, as padding is.
    bridge.sealer.seal(9, b"later", 3, &mut frames).unwrap();
    bridge.sealer.seal(0, b"data", 0, &mut frames).unwrap();
    bridge.sealed = frames;
    bridge.flush().await.unwrap();
    let mut data = [0; 4];
    client.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"data");
    assert!(client.seeded);
    let picked: std::collections::HashSet<u16> =
        (0..2000).map(|_| client.lengths.pick().unwrap()).collect();
    let expected = Distribution::new(&SEED, frame::LONGEST);
    let expected: std::collections::HashSet<u16> =
        (0..20_000).map(|_| expected.pick().unwrap()).collect();
    assert!(picked.is_subset(&expected));
}

/// What is written goes out though it is flushed only once and the task then
/// only reads, as TLS does while it shakes hands.
#[tokio::test(start_paused = true)]
async fn data_written_goes_out_while_its_writer_only_reads() {
    for pace in [Pace::AtOnce, Pace::Paused, Pace::Shaped] {
        for room in [45, 1 << 20] {
            let (mut client, mut bridge) = connected(pace, room).await;
            let answering = tokio::spawn(async move {
                let mut asked = [0; 9000];
                bridge.read_exact(&mut asked).await.unwrap();
                bridge.write_all(&asked).await.unwrap();
                bridge.flush().await.unwrap();
            });
            client.write_all(&[7; 9000]).await.unwrap();
            let once = std::future::poll_fn(|cx| {
                Poll::Ready(Pin::new(&mut client).poll_flush(cx).is_ready())
            });
            once.await;
            let mut answer = [0; 9000];
            let read =
                tokio::time::timeout(Duration::from_secs(60), client.read_exact(&mut answer));
            read.await.unwrap().unwrap();
            assert_eq!(answer, [7; 9000]);
            // The padding after the answer is left unread.
            answering.abort();
        }
    }
}

/// A flush that waits is woken though another task reads meanwhile.
#[tokio::test(start_paused = true)]
async fn a_flush_ends_while_another_task_reads() {
    for pace in [Pace::Paused, Pace::Shaped] {
        let (client, mut bridge) = connected(pace, 1 << 20).await;
        let (mut reads, mut writes) = tokio::io::split(client);
        let reading = tokio::spawn(async move { reads.read(&mut [0; 1]).await.unwrap() });
        writes.write_all(&vec![7; 50_000]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(60), writes.flush())
            .await
            .unwrap()
            .unwrap();
        bridge.write_all(&[1]).await.unwrap();
        bridge.flush().await.unwrap();
        assert_eq!(reading.await.unwrap(), 1);
    }
}

/// Written segments have the lengths of the distribution.
#[tokio::test(start_paused = true)]
async fn a_shaped_write_has_a_length_of_the_distribution() {
    let (mut client, _bridge) = connected(Pace::Shaped, 1 << 20).await;
    client.lengths = Distribution::new(&SEED, frame::LONGEST);
    let expected: std::collections::HashSet<u16> = (0..20_000)
        .map(|_| client.lengths.pick().unwrap())
        .collect();
    for length in [1, 500, 5000] {
        client.sealed.clear();
        client
            .sealer
            .seal(0, &vec![0; length % 1400], 0, &mut client.sealed)
            .unwrap();
        while !client.sealed.is_empty() {
            let next = client.next_write().unwrap();
            assert!(expected.contains(&u16::try_from(next).unwrap()), "{next}");
            client.sealed.advance(next);
        }
    }
}

#[tokio::test]
async fn a_bridge_that_does_not_know_the_client_refuses_it() {
    // Its clock is two hours ahead of this one, so no code is right.
    let (near, far) = duplex(1 << 16);
    let answering = tokio::spawn(async move {
        let answered = tokio::time::timeout(Duration::from_millis(100), answer(far, 2)).await;
        assert!(answered.is_err() || answered.unwrap().is_none());
    });
    let error = shake_hands(bridge(Pace::AtOnce), Keys::generate().unwrap(), near)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
    assert!(error.to_string().contains("clock"), "{error}");
    answering.await.unwrap();
}

/// Makes the handshake over `stream`, the one connection there is, and
/// returns why it failed.
async fn refused(client: crate::Client, stream: tokio::io::DuplexStream) -> Error {
    client
        .carry(crate::Once(Mutex::new(Some(stream))))
        .await
        .unwrap_err()
}

/// A bridge that answers with nothing is waited for no longer than the
/// limit, and one that answers with anything else no further than it.
#[tokio::test(start_paused = true)]
async fn a_handshake_ends_whatever_the_bridge_does() {
    let cert = certificate_of(&identity());
    let client = || {
        crate::Transport::Obfs4
            .client([("cert", cert.as_str()), ("iat-mode", "0")])
            .unwrap()
    };
    let (near, _far) = duplex(1 << 16);
    let error = refused(client(), near).await;
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    let (near, mut far) = duplex(1 << 16);
    far.write_all(&vec![0x5a; 20_000]).await.unwrap();
    let error = refused(client(), near).await;
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

/// A changed bit in a frame ends the connection, and so does an end in the
/// middle of one.
#[tokio::test]
async fn a_changed_or_cut_frame_is_an_error() {
    for place in 0..41 {
        let (mut client, mut bridge) = connected(Pace::AtOnce, 1 << 20).await;
        let mut frames = BytesMut::new();
        bridge
            .sealer
            .seal(0, b"some data", 11, &mut frames)
            .unwrap();
        assert_eq!(frames.len(), 41);
        frames[place] ^= 1;
        // Enough after it for the longest length a changed one can have.
        frames.extend_from_slice(&[0; 1448]);
        bridge.stream.write_all(&frames).await.unwrap();
        let error = client.read(&mut [0; 10]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{place}");
        // Whatever comes after it, the stream has failed.
        let error = client.read(&mut [0; 10]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{place}");
    }
    for cut in 1..41 {
        let (mut client, mut bridge) = connected(Pace::AtOnce, 1 << 20).await;
        let mut frames = BytesMut::new();
        bridge
            .sealer
            .seal(0, b"some data", 11, &mut frames)
            .unwrap();
        bridge.stream.write_all(&frames[..cut]).await.unwrap();
        drop(bridge);
        let error = client.read(&mut [0; 10]).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{cut}");
    }
}

#[test]
fn frames_are_those_of_lyrebird() {
    let material = vectors::bytes(vectors::MATERIAL);
    let material: &[u8; frame::MATERIAL] = material.first_chunk().unwrap();
    let mut opener = Opener::new(material);
    let mut received = BytesMut::new();
    for (_, sealed) in vectors::FRAMES {
        received.extend_from_slice(&vectors::bytes(sealed));
    }
    // The first recorded frame holds no packet at all, which is an error.
    assert!(opener.open(&mut received).is_err());
    let packet = opener.open(&mut received).unwrap().unwrap();
    assert_eq!(packet.kind, 0);
    assert_eq!(&packet.payload[..], b"hello");
    // Sealing the same is the same, one frame on.
    let mut sealer = Sealer::new(material);
    let mut frames = BytesMut::new();
    sealer.seal(0, b"", 0, &mut frames).unwrap();
    frames.clear();
    sealer.seal(0, b"hello", 0, &mut frames).unwrap();
    assert_eq!(&frames[..], vectors::bytes(vectors::FRAMES[1].1));
}

fn certificate_of(identity: &Identity) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = [&identity.node[..], &identity.key].concat();
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let number = group
            .iter()
            .chain([&0; 2])
            .take(3)
            .fold(0, |number, byte| number << 8 | usize::from(*byte));
        for shift in [18, 12, 6, 0] {
            text.push(char::from(DIGITS[number >> shift & 63]));
        }
    }
    text.truncate(70);
    text
}

#[test]
fn parameters_are_read_as_lyrebird_reads_them() {
    let cert = &*certificate_of(&identity());
    let read = |parameters: &[(&str, &str)]| Bridge::read(parameters.iter().copied());
    for (mode, pace) in [
        ("0", Pace::AtOnce),
        ("1", Pace::Paused),
        ("2", Pace::Shaped),
    ] {
        let bridge = read(&[("cert", cert), ("iat-mode", mode), ("later", "x")]).unwrap();
        assert_eq!(bridge.identity.node, NODE);
        assert_eq!(bridge.identity.key, identity().key);
        assert_eq!(bridge.pace, pace);
    }
    let padded = &*format!("{cert}==");
    let short = &cert[..69];
    let other = &*format!("é{}", &cert[2..]);
    for parameters in [
        &[][..],
        &[("cert", cert)],
        &[("iat-mode", "0")],
        &[("cert", cert), ("iat-mode", "3")],
        &[("cert", cert), ("iat-mode", "")],
        &[("cert", ""), ("iat-mode", "0")],
        &[("cert", padded), ("iat-mode", "0")],
        &[("cert", short), ("iat-mode", "0")],
        &[("cert", other), ("iat-mode", "0")],
    ] {
        let mistake = read(parameters).err().unwrap();
        assert!(!mistake.contains(&cert[..8]), "{mistake}");
    }
}

/// Whatever a bridge sends, cut however it is, the client neither panics
/// nor reads data that the bridge did not seal.
#[tokio::test(start_paused = true)]
async fn random_answers_and_frames_are_only_errors() {
    for round in 0..300_u16 {
        let mut noise = vec![0; usize::from(random::up_to(3000).unwrap())];
        random::fill(&mut noise).unwrap();
        let (near, mut far) = duplex(1 << 16);
        far.write_all(&noise).await.unwrap();
        drop(far);
        assert!(
            shake_hands(bridge(Pace::AtOnce), Keys::generate().unwrap(), near)
                .await
                .is_err()
        );
        if round % 10 == 0 {
            let (mut client, mut bridge) = connected(Pace::AtOnce, 1 << 16).await;
            bridge.stream.write_all(&noise).await.unwrap();
            drop(bridge);
            let mut read = Vec::new();
            let ended = client.read_to_end(&mut read).await;
            assert!(read.is_empty() && (ended.is_err() || noise.is_empty()));
        }
    }
}
