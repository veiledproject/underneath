//! Every input of the public interface, given what a careless application
//! might pass on from its own users: oversized, malformed, and added to in
//! a loop that never ends. Each is refused with an error, at once, and
//! nothing is reached: no test here starts the Tor client or needs the
//! network.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};

use underneath::net::TcpStream;
use underneath::onion::{ClientKey, ClientPublicKey, OnionAddr, OnionKey};
use underneath::{Config, Keep, Reach, Session};

/// Text far longer than any input Underneath takes.
fn huge() -> String {
    "x".repeat(128 * 1024)
}

fn session() -> Session {
    Session::new(Config::new("bounds").keep(Keep::Nothing)).unwrap()
}

#[test]
fn a_configuration_given_too_much_is_refused() {
    let refused = |config: Config| {
        let error = Session::new(config.keep(Keep::Nothing)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
    };
    refused(Config::new(&huge()));
    refused(Config::new("bounds").resolve(&huge(), [IpAddr::from([10, 0, 0, 1])]));
    // An endless supply of addresses is never drained.
    refused(Config::new("bounds").resolve(
        "printer.lan",
        std::iter::repeat(IpAddr::from([10, 0, 0, 1])),
    ));
    let many_names = (0..=4096).fold(Config::new("bounds"), |config, number| {
        config.resolve(&format!("host{number}.lan"), [IpAddr::from([10, 0, 0, 1])])
    });
    refused(many_names);
    refused(Config::new("bounds").state_folder(format!("/{}", huge())));
    refused(Config::new("bounds").working_folder(format!("/{}", huge())));
    let key = ClientKey::generate(OnionKey::generate().unwrap().address()).unwrap();
    refused(Config::new("bounds").client_keys(std::iter::repeat(key)));
    let program = if cfg!(windows) { r"C:\x.exe" } else { "/x" };
    let transport = underneath::bridge::Transport::new(program, ["obfs4"]).unwrap();
    refused(Config::new("bounds").transport(transport.clone().args(std::iter::repeat("a"))));
    refused(Config::new("bounds").transport(transport.clone().arg(huge())));
    refused(Config::new("bounds").transport(transport.arg("a\0b")));
    let bridge: underneath::bridge::Bridge =
        "192.0.2.7:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413"
            .parse()
            .unwrap();
    let bridges = || std::iter::repeat(bridge.clone());
    refused(Config::new("bounds").bridges(bridges()));
    refused(Config::new("bounds").reach(Reach::bridges(bridges())));
    refused(Config::new("bounds").reach(Reach::automatic().prefer(bridges())));
}

#[test]
fn a_session_added_to_in_a_loop_stops_at_its_limit() {
    let session = session();
    let address = IpAddr::from([10, 0, 0, 1]);
    for number in 0..4096 {
        session
            .resolve(&format!("host{number}.lan"), [address])
            .unwrap();
    }
    let full = session.resolve("one-more.lan", [address]).unwrap_err();
    assert_eq!(full.kind(), ErrorKind::InvalidInput);
    // A name already there may still be changed, and a removed one frees
    // room.
    session.resolve("host7.lan", [address]).unwrap();
    assert!(session.forget_name("host7.lan"));
    session.resolve("one-more.lan", [address]).unwrap();
    let endless = session
        .resolve("x.lan", std::iter::repeat(address))
        .unwrap_err();
    assert_eq!(endless.kind(), ErrorKind::InvalidInput);
    assert!(!session.forget_name(&huge()));

    for _ in 0..1024 {
        let key = ClientKey::generate(OnionKey::generate().unwrap().address()).unwrap();
        session.add_client_key(key).unwrap();
    }
    let key = ClientKey::generate(OnionKey::generate().unwrap().address()).unwrap();
    assert_eq!(
        session.add_client_key(key).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    for _ in 0..1024 {
        session
            .add_onion_key(OnionKey::generate().unwrap())
            .unwrap();
    }
    let full = session
        .add_onion_key(OnionKey::generate().unwrap())
        .unwrap_err();
    assert_eq!(full.kind(), ErrorKind::InvalidInput);
}

#[test]
fn an_address_of_any_length_is_judged_before_it_is_read() {
    let session = session();
    let huge = huge();
    session.remove_client_key(&huge).unwrap();
    session.remove_onion_key(&huge);
    assert!(session.set_onion_published(&huge, false).is_err());
    assert_eq!(session.onion_clients(&huge), None);
    assert!(!session.is_onion_listened(&huge));
    assert!(session.keep_onion_key(&huge).is_err());
    assert!(underneath::purge(&huge).is_err());
    let client = ClientKey::generate(OnionKey::generate().unwrap().address())
        .unwrap()
        .public_key();
    let endless = session
        .set_onion_clients(
            OnionKey::generate().unwrap().address(),
            std::iter::repeat(client),
        )
        .unwrap_err();
    assert_eq!(endless.kind(), ErrorKind::InvalidInput);
}

#[test]
fn text_that_is_no_key_bridge_or_address_is_refused_before_it_is_parsed() {
    let huge = huge();
    assert!(ClientKey::parse(&huge).is_err());
    assert!(ClientPublicKey::parse(&huge).is_err());
    assert!(huge.parse::<OnionAddr>().is_err());
    assert!(OnionAddr::new(&huge, 80).is_err());
    assert!(ClientKey::generate(&huge).is_err());
    assert!(huge.parse::<underneath::bridge::Bridge>().is_err());
    assert!(
        "obfs4 192.0.2.1:443\nBridge x"
            .parse::<underneath::bridge::Bridge>()
            .is_err()
    );
    let program = format!("/{huge}");
    assert!(underneath::bridge::Transport::new(program, ["obfs4"]).is_err());
    let program = if cfg!(windows) { r"C:\x.exe" } else { "/x" };
    assert!(underneath::bridge::Transport::new(program, [huge.as_str()]).is_err());
    assert!(underneath::bridge::Transport::new(program, std::iter::repeat("obfs4")).is_err());
    assert!(underneath::local::interface_index(&huge).is_err());
}

#[tokio::test]
async fn a_connection_or_lookup_given_too_much_fails_at_once() {
    let session = session();
    let net = session.net();
    let invalid =
        |error: std::io::Error| assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
    invalid(TcpStream::connect(&net, huge()).await.unwrap_err());
    invalid(TcpStream::connect_early(&net, huge()).await.unwrap_err());
    invalid(
        TcpStream::connect(&net, (huge().as_str(), 80))
            .await
            .unwrap_err(),
    );
    invalid(underneath::names::lookup(&net, &huge()).await.unwrap_err());
    let many: Vec<SocketAddr> = (0..1025_u16)
        .map(|port| SocketAddr::from(([10, 0, 0, 1], port)))
        .collect();
    invalid(TcpStream::connect(&net, &many[..]).await.unwrap_err());
    let ports: Vec<u16> = (1..=65).collect();
    let allowing = net.exit_allowing(&ports);
    invalid(
        TcpStream::connect(&allowing, "192.0.2.1:80")
            .await
            .unwrap_err(),
    );
    // A long isolation key is held as its digest, and nothing fails for it.
    let _isolated = net.isolated(&huge());
    #[cfg(unix)]
    invalid(
        underneath::net::UnixStream::connect(&net, format!("/{}", huge()))
            .await
            .unwrap_err(),
    );
    assert!(
        !session.is_started(),
        "a refused input started the Tor client"
    );
}

#[test]
fn a_hosts_file_that_lists_too_many_names_is_never_read_in_part() {
    let dir = std::env::temp_dir().join(format!("underneath-bounds-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("hosts");
    let open = |file: &std::path::Path| {
        Session::new(Config::new("bounds").keep(Keep::Nothing).hosts_file(file)).unwrap()
    };
    // A file within the limit answers the name.
    std::fs::write(&file, "10.0.0.1 n7.example.com\n").unwrap();
    let found = underneath::names::lookup_known(&open(&file).net(), "n7.example.com").unwrap();
    assert!(found.is_some());
    // One over it fails as a file that cannot be read: the name is not
    // answered, and never goes to Tor.
    let names = (0..=(1 << 20)).fold(String::new(), |mut names, number| {
        use std::fmt::Write as _;
        let _ = write!(names, " n{number}.example.com");
        names
    });
    std::fs::write(&file, format!("10.0.0.1{names}\n")).unwrap();
    let found = underneath::names::lookup_known(&open(&file).net(), "n7.example.com");
    assert!(found.is_err(), "{found:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}
