//! The lab's private Tor network: directory authorities, exit relays, a
//! bridge with an obfs4 port and a webtunnel server behind a web server, a
//! destination for the exits, a resolver that gives the exits the
//! destination's name, and one that gives the container's system the name of
//! the web server. Each is a C Tor, socat or
//! dnsmasq process with its own address on the loopback interface of a
//! container that has no other network.
//!
//! The addresses are in 198.18.0.0/15, the block reserved for testing
//! networks, which is neither private nor routed. The crate reaches it
//! through Tor like any public address, and the relays and the bridge treat
//! it as the internet. Nothing else is reachable in the container, so the
//! exits can accept every address; clients would read an exit policy that
//! names only the destination as one that exits nowhere.
//!
//! The network is built afresh for each run of the lab, when the first
//! scenario starts, and its processes end with the run. Each runs under a
//! shell that stops it once the lab's end of a pipe closes, which happens
//! however the lab ends.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The number of directory authorities, enough for a majority to sign a
/// consensus.
const AUTHORITIES: u8 = 3;

/// The number of relays besides the authorities, all of them exits.
/// Together with the authorities, there are enough for the circuits of an
/// onion service and its clients, which may not share a relay, and for a
/// client whose first relays fail to have many others to choose from.
const RELAYS: u8 = 14;

/// The last octet of the bridge's address.
const BRIDGE: u8 = 20;

/// The onion router port of every node, the authorities' directory port,
/// and the bridge's ports: that of obfs4, that of its web server, and that
/// of webtunnel, which the web server passes connections on to.
const OR_PORT: u16 = 5000;
const DIR_PORT: u16 = 7000;
const OBFS4_PORT: u16 = 6000;
const WEB_PORT: u16 = 6443;
const WEBTUNNEL_PORT: u16 = 6001;

/// The ports of meek's two servers, which the web server passes requests on
/// to: that of the bridge, and one that leads to [`service`].
const MEEK_PORT: u16 = 6002;
const REFLECTOR_PORT: u16 = 6003;

/// The port of the stand-in for the service of the Tor Project's that gives
/// bridges, its name, and the file that has what it is asked.
const SERVICE_PORT: u16 = 7443;
pub(crate) const SERVICE_NAME: &str = "bridges.example.net";
const REQUESTS: &str = "requests.log";

/// A port that passes connections on to the bridge's onion router port, until
/// something connects to [`CUT_PORT`]: from then on it refuses them.
const PASSING_PORT: u16 = 5001;

/// The port of dnstt's server, the domain it answers for, and the ports of the
/// resolvers that pass questions on to it: over HTTPS, where the web server
/// passes them on to the one after, and over TLS.
const DNSTT_PORT: u16 = 5300;
const DNSTT_DOMAIN: &str = "t.example.net";
const HTTPS_RESOLVER_PORT: u16 = 8443;
const HTTP_RESOLVER_PORT: u16 = 8053;
const TLS_RESOLVER_PORT: u16 = 8853;

/// The ports of snowflake's broker, which finds the client a volunteer, and
/// of its server, which the volunteer passes the connection on to.
const BROKER_PORT: u16 = 6004;
const SNOWFLAKE_PORT: u16 = 6005;

/// The port of the server that tells the client and the volunteer their own
/// addresses.
const STUN_PORT: u16 = 3478;

/// The server of meek, the project's own.
const MEEK_SERVER: &str = "/usr/local/bin/meek-server";

/// The file that has what the system's resolver is asked.
const ASKED: &str = "asked.log";

/// The name of the bridge's web server, which only the system's resolver
/// knows the address of, and the path webtunnel is behind.
pub(crate) const WEB_NAME: &str = "website.example.net";
const WEBTUNNEL_PATH: &str = "/a/path/that/is/secret";

/// The destination the exits connect to, the name the lab's resolver gives
/// it, and what it sends on each connection.
const DESTINATION_IP: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);
pub(crate) const DESTINATION: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(DESTINATION_IP), 80);
pub(crate) const DESTINATION_NAME: &str = "destination.example.net";
pub(crate) const ANSWER: &str = "from the destination of the lab";

/// Two more ports of the destination, each of which sends the address a
/// connection came from, which is the exit relay it left through: every
/// relay connects out from its own address.
pub(crate) const PEER_PORTS: [u16; 2] = [81, 82];

/// A port of the destination that sends back what it reads until the end
/// of the stream, and then ends its own.
pub(crate) const ECHO_PORT: u16 = 83;

/// A port of the destination that sends [`LARGE`] bytes.
pub(crate) const LARGE_PORT: u16 = 86;
const LARGE: u64 = 4 << 30;

/// A port of the destination that ends what listens at [`passing_bridge`],
/// with every connection it passes on.
pub(crate) const CUT_PORT: u16 = 84;

/// The resolver the exits ask, which knows only the destination's name.
/// C Tor's exits cannot answer any name without a resolver.
const RESOLVER: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 53);

/// The resolver of the container's system, which knows only the name of the
/// bridge's web server and writes down every name it is asked for.
const SYSTEM_RESOLVER: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 54);

/// How long the network may take to agree on its first consensus.
const FORMING: Duration = Duration::from_secs(240);

/// Returns the address of node `node`.
fn address(node: u8) -> Ipv4Addr {
    Ipv4Addr::new(198, 18, 0, node)
}

/// Returns the network the lab runs on, started once per run.
pub(crate) fn network() -> &'static Network {
    static NETWORK: OnceLock<Network> = OnceLock::new();
    NETWORK.get_or_init(Network::start)
}

/// The running network: where its description is, and what a scenario may
/// connect to.
pub(crate) struct Network {
    /// The folder that holds its nodes and its description.
    dir: PathBuf,
    /// The bridge's RSA identity.
    bridge_identity: String,
    /// Its processes, which run as long as the lab does.
    _processes: Vec<Lifelong>,
}

impl Network {
    /// Gives the nodes their addresses, creates the authorities' keys and
    /// every node's configuration, starts the nodes and the destination,
    /// and waits for the bridge and for a consensus that lists every relay.
    fn start() -> Self {
        assert!(
            std::env::var_os("UNDERNEATH_LAB_CONTAINER").is_some(),
            "the lab changes the container it runs in: run it with cargo xtask lab"
        );
        let dir = std::env::temp_dir().join(format!("underneath-lab-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the lab's folder");
        let nodes: Vec<u8> = (1..=AUTHORITIES + RELAYS).chain([BRIDGE]).collect();
        for node in &nodes {
            add_address(address(*node));
        }
        add_address(DESTINATION_IP);
        add_address(RESOLVER);
        add_address(SYSTEM_RESOLVER);
        std::fs::write(
            "/etc/resolv.conf",
            format!("nameserver {SYSTEM_RESOLVER}\nsearch local.example.net\n"),
        )
        .expect("the system's resolver's configuration");
        std::fs::write(dir.join("resolv.conf"), format!("nameserver {RESOLVER}\n"))
            .expect("the exits' resolver's configuration");

        let authorities: Vec<Authority> = (1..=AUTHORITIES)
            .map(|node| Authority::make(&dir, node))
            .collect();
        let mut lifelines = Vec::new();
        for node in &nodes {
            let folder = node_folder(&dir, *node);
            std::fs::create_dir_all(&folder).expect("a node's folder");
            private(&folder);
            let torrc = folder.join("torrc");
            std::fs::write(&torrc, torrc_of(*node, &dir, &folder, &authorities)).expect("a torrc");
            lifelines.push(lifelong(
                Command::new("tor").arg("-f").arg(&torrc).arg("--quiet"),
                &folder.join("tor.log"),
            ));
        }
        lifelines.push(web_server(&dir));
        lifelines.push(reflector(&dir));
        lifelines.extend(dnstt(&dir));
        lifelines.push(lifelong(
            Command::new("dnsmasq")
                .args([
                    "--keep-in-foreground",
                    "--no-resolv",
                    "--no-hosts",
                    "--bind-interfaces",
                    "--user=root",
                    "--port=53",
                ])
                .arg(format!("--listen-address={RESOLVER}"))
                // A host record answers the name's address and the
                // address's name (its PTR record) alike.
                .arg(format!("--host-record={DESTINATION_NAME},{DESTINATION_IP}"))
                // It is the resolver of a client of dnstt as well.
                .args(["--edns-packet-max=4096", "--dns-forward-max=1000"])
                .arg(format!(
                    "--server=/{DNSTT_DOMAIN}/{}#{DNSTT_PORT}",
                    address(BRIDGE)
                )),
            &dir.join("resolver.log"),
        ));
        lifelines.push(lifelong(
            Command::new("dnsmasq")
                .args([
                    "--keep-in-foreground",
                    "--conf-file=/dev/null",
                    "--user=root",
                    "--no-hosts",
                    "--no-resolv",
                    "--bind-interfaces",
                    "--port=53",
                    "--log-queries",
                    "--log-facility=-",
                ])
                .arg(format!("--listen-address={SYSTEM_RESOLVER}"))
                .arg(format!("--host-record={WEB_NAME},{}", address(BRIDGE)))
                .arg(format!("--host-record={SERVICE_NAME},{}", address(BRIDGE))),
            &dir.join(ASKED),
        ));
        lifelines.push(lifelong(
            Command::new("socat")
                .arg(format!(
                    "TCP-LISTEN:{},bind={},reuseaddr,fork,backlog=128",
                    DESTINATION.port(),
                    DESTINATION.ip()
                ))
                .arg(format!("SYSTEM:echo '{ANSWER}'")),
            &dir.join("destination.log"),
        ));
        for port in PEER_PORTS {
            lifelines.push(lifelong(
                Command::new("socat")
                    .arg(format!(
                        "TCP-LISTEN:{port},bind={},reuseaddr,fork",
                        DESTINATION.ip()
                    ))
                    .arg("SYSTEM:echo \"$SOCAT_PEERADDR\""),
                &dir.join(format!("destination-{port}.log")),
            ));
        }
        lifelines.push(lifelong(
            Command::new("socat")
                .arg(format!(
                    "TCP-LISTEN:{ECHO_PORT},bind={},reuseaddr,fork",
                    DESTINATION.ip()
                ))
                .arg("EXEC:cat"),
            &dir.join("destination-echo.log"),
        ));
        lifelines.push(lifelong(
            Command::new("socat")
                .arg("-U")
                .arg(format!(
                    "TCP-LISTEN:{LARGE_PORT},bind={},reuseaddr,fork",
                    DESTINATION.ip()
                ))
                .arg(format!("EXEC:head -c {LARGE} /dev/zero")),
            &dir.join("destination-large.log"),
        ));
        lifelines.push(lifelong(
            Command::new("socat")
                .arg(format!(
                    "TCP-LISTEN:{PASSING_PORT},bind={},reuseaddr,fork",
                    passing_bridge().ip()
                ))
                .arg(format!("TCP:{}", bridge())),
            &dir.join("passing.log"),
        ));
        // Each connection is passed on by a process of its own, which its
        // command line shows. The pattern does not match the script itself.
        let cut = dir.join("cut.sh");
        let (last, first) = (PASSING_PORT % 10, PASSING_PORT / 10);
        std::fs::write(
            &cut,
            format!(
                "for each in /proc/[0-9]*; do\n\
                 grep -q 'LISTEN:{first}[{last}],' \"$each/cmdline\" 2>/dev/null &&\n\
                 kill \"${{each#/proc/}}\"\n\
                 done\n\
                 : >{}\n\
                 echo cut\n",
                dir.join(CUT).display()
            ),
        )
        .expect("written");
        lifelines.push(lifelong(
            Command::new("socat")
                .arg(format!(
                    "TCP-LISTEN:{CUT_PORT},bind={},reuseaddr,fork",
                    DESTINATION.ip()
                ))
                .arg(format!("EXEC:/bin/sh {}", cut.display())),
            &dir.join("cut.log"),
        ));

        // A scenario starts no program, so it asks for silence by a file.
        let silencer = dir.join("silencer.sh");
        std::fs::write(&silencer, SILENCER).expect("written");
        lifelines.push(lifelong(
            Command::new("/bin/sh")
                .arg(&silencer)
                .arg(dir.join(SILENT))
                .arg(dir.join(DONE)),
            &dir.join("silencer.log"),
        ));

        let bridge_identity = wait_for(&dir, || fingerprint(&node_folder(&dir, BRIDGE)));
        lifelines.extend(snowflake(&dir, &bridge_identity));

        let network = Self {
            bridge_identity,
            dir,
            _processes: lifelines,
        };
        network.describe(&authorities);
        network
    }

    /// Writes the network's description for the scenarios into its folder:
    /// a line for each authority, and the bridge's lines.
    fn describe(&self, authorities: &[Authority]) {
        let relays = usize::from(AUTHORITIES + RELAYS);
        // The bridge serves the consensus it holds itself, which can be an
        // earlier one than the authorities', made before the relays joined.
        for node in [1, BRIDGE] {
            let consensus = node_folder(&self.dir, node).join("cached-microdesc-consensus");
            wait_for(&self.dir, || {
                let listed = std::fs::read_to_string(&consensus).ok()?;
                (listed.lines().filter(|line| line.starts_with("r ")).count() >= relays)
                    .then_some(())
            });
        }
        let lines: Vec<String> = authorities.iter().map(Authority::line).collect();
        std::fs::write(self.dir.join("authorities"), lines.join("\n")).expect("written");
        let obfs4 = wait_for(&self.dir, || {
            let made = std::fs::read_to_string(
                node_folder(&self.dir, BRIDGE).join("pt_state/obfs4_bridgeline.txt"),
            )
            .ok()?;
            let options = made
                .lines()
                .find_map(|line| {
                    line.strip_prefix("Bridge obfs4 <IP ADDRESS>:<PORT> <FINGERPRINT> ")
                })?
                .to_owned();
            Some(options)
        });
        std::fs::write(
            self.dir.join("bridge"),
            format!("{} {}", bridge(), self.bridge_identity),
        )
        .expect("written");
        std::fs::write(
            self.dir.join("bridge-passing"),
            format!("{} {}", passing_bridge(), self.bridge_identity),
        )
        .expect("written");
        std::fs::write(
            self.dir.join("bridge-obfs4"),
            format!("obfs4 {} {} {obfs4}", obfs4_bridge(), self.bridge_identity),
        )
        .expect("written");
        self.describe_service(&obfs4);
        self.describe_dnstt();
        let identity = &self.bridge_identity;
        let snowflake = format!("snowflake 192.0.2.3:80 {identity} fingerprint={identity}");
        std::fs::write(
            self.dir.join("bridge-snowflake"),
            format!(
                "{snowflake} url=https://{WEB_NAME}:{WEB_PORT}/snowflake/ \
                 ice=stun:{WEB_NAME}:{STUN_PORT} cert={}",
                certificate_hash(&self.dir)
            ),
        )
        .expect("written");
        // Its own client takes a broker without TLS, and no certificate of
        // the lab's.
        std::fs::write(
            self.dir.join("bridge-snowflake-client"),
            format!(
                "{snowflake} url=http://{host}:{BROKER_PORT}/ ice=stun:{host}:{STUN_PORT}",
                host = address(BRIDGE),
            ),
        )
        .expect("written");
        std::fs::write(
            self.dir.join("bridge-webtunnel"),
            format!(
                "webtunnel {} {} url=https://{WEB_NAME}{WEBTUNNEL_PATH} cert={}",
                webtunnel_bridge(),
                self.bridge_identity,
                certificate_hash(&self.dir)
            ),
        )
        .expect("written");
        // As Tor gives such a line out: with an address made up.
        std::fs::write(
            self.dir.join("bridge-webtunnel-named"),
            format!(
                "webtunnel [2001:db8:1:2::3]:443 {} url=https://{WEB_NAME}:{WEB_PORT}{WEBTUNNEL_PATH} \
                 cert={}",
                self.bridge_identity,
                certificate_hash(&self.dir)
            ),
        )
        .expect("written");
    }

    /// Writes the lines of the bridge behind dnstt, one for each way to ask a
    /// resolver, and one whose first resolver does not answer.
    fn describe_dnstt(&self) {
        let key = std::fs::read_to_string(self.dir.join("dnstt.pub")).expect("dnstt's key");
        let line = |ways: &str| {
            format!(
                "dnstt 192.0.2.4:80 {} {ways} pubkey={} domain={DNSTT_DOMAIN} cert={}",
                self.bridge_identity,
                key.trim(),
                certificate_hash(&self.dir)
            )
        };
        let [https, tls, udp] = dnstt_resolvers();
        let https = format!("doh=https://{WEB_NAME}:{}/dns-query", https.port());
        let nobody = format!("{}:9", tls.ip());
        for (file, ways) in [
            ("bridge-dnstt-https", https.clone()),
            ("bridge-dnstt-tls", format!("dot={WEB_NAME}:{}", tls.port())),
            ("bridge-dnstt-udp", format!("udp={udp}")),
            ("bridge-dnstt-other", format!("udp={nobody} {https}")),
        ] {
            std::fs::write(self.dir.join(file), line(&ways)).expect("written");
        }
    }

    /// Writes the lines of the bridges behind meek, and what the service that
    /// gives bridges answers under each address: with bridges, the first of
    /// which does not work; that none are needed; and, twice, that none work
    /// in the country, though it has some by default.
    fn describe_service(&self, obfs4: &str) {
        let hash = certificate_hash(&self.dir);
        for (file, path) in [("bridge-meek", "bridge"), ("reflector", "service")] {
            std::fs::write(
                self.dir.join(file),
                format!(
                    "meek_lite 192.0.2.20:80 {} url=https://{WEB_NAME}:{WEB_PORT}/{path}/ \
                     front={WEB_NAME} cert={hash}",
                    self.bridge_identity,
                ),
            )
            .expect("written");
        }
        let line = |at| format!("obfs4 {at} {} {obfs4}", self.bridge_identity);
        let closed = SocketAddr::new(obfs4_bridge().ip(), 9);
        let given = format!(
            r#"{{"settings": [{{"bridges": {{"type": "obfs4", "source": "bridgedb",
             "bridge_strings": ["{}", "{}"]}}}}], "country": "de"}}"#,
            line(closed),
            line(obfs4_bridge())
        );
        let plain = format!("{} {}", bridge(), self.bridge_identity);
        let two = format!(
            r#"{{"settings": [{{"bridges": {{"bridge_strings": ["{}"]}}}},
             {{"bridges": {{"bridge_strings": ["{plain}"]}}}}], "country": "de"}}"#,
            line(obfs4_bridge())
        );
        let none = r#"{"errors": [{"code": 404, "detail": "none for the country"}]}"#;
        let unneeded = r#"{"settings": [], "country": "se"}"#;
        for (folder, asked, answer) in [
            ("some", "settings", given.as_str()),
            ("once", "settings", &given),
            ("two", "settings", &two),
            ("unneeded", "settings", unneeded),
            ("none", "settings", none),
            ("none", "defaults", &given),
            ("blocked", "settings", unneeded),
            ("blocked", "defaults", &given),
        ] {
            let folder = self.dir.join("web/service").join(folder);
            std::fs::create_dir_all(&folder).expect("the service's folder");
            std::fs::write(folder.join(asked), answer).expect("written");
        }
    }

    /// Returns the requests the service that gives bridges has had for what
    /// is in `folder`.
    pub(crate) fn requests(&self, folder: &str) -> Vec<String> {
        let folder = format!(" /{folder}/");
        std::fs::read_to_string(self.dir.join(REQUESTS))
            .expect("the record of the service")
            .lines()
            .filter(|line| line.contains(&folder))
            .map(str::to_owned)
            .collect()
    }

    /// Returns the names the system's resolver has been asked for, in order.
    pub(crate) fn names_asked(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join(ASKED))
            .expect("the record of the system's resolver")
            .lines()
            .filter_map(|line| {
                let (_, question) = line.split_once("query[")?;
                question.split_whitespace().nth(1).map(str::to_owned)
            })
            .collect()
    }

    /// Returns the folder a scenario reads the network's description from.
    pub(crate) fn description(&self) -> &Path {
        &self.dir
    }
}

/// Returns the onion router ports of the authorities and relays, which are
/// every relay in the consensus.
pub(crate) fn relays() -> HashSet<SocketAddr> {
    (1..=AUTHORITIES + RELAYS)
        .map(|node| SocketAddr::new(address(node).into(), OR_PORT))
        .collect()
}

/// The files by which a scenario asks for silence, and learns that it is so.
const SILENT: &str = "silent";
const DONE: &str = "silenced";

/// The addresses a client that binds one may have, one at a time.
pub(crate) const HOMES: [Ipv4Addr; 2] = [
    Ipv4Addr::new(198, 18, 200, 1),
    Ipv4Addr::new(198, 18, 200, 2),
];

/// Drops every packet between a client and the addresses in the file named
/// first, once it is there, and no others; then moves it to the second name.
///
/// A client binds no address, so its connection to an address of this machine
/// comes from that same address, while a relay's comes from the relay's own.
/// The relays still reach each other, as they do when only a user's way to
/// one of them fails.
const SILENCER: &str = r#"
while sleep 0.1; do
    [ -e "$1" ] || continue
    tc qdisc del dev lo root 2>/dev/null
    read -r first others <"$1"
    if [ "$first" = all ]; then
        tc qdisc add dev lo root netem limit 100000 $others || exit 1
    elif [ "$first" = at ]; then
        for home in $others; do
            ip address del "$home/32" dev lo 2>/dev/null
        done
        ip address add "${others%% *}/32" dev lo || exit 1
    elif [ -n "$first" ]; then
        tc qdisc add dev lo root handle 1: prio \
            priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 &&
            tc qdisc add dev lo parent 1:3 netem loss 100% || exit 1
        if [ "$first" = beside ]; then
            tc qdisc add dev lo parent 1:1 netem limit 100000 $others || exit 1
        fi
        while read -r from to; do
            [ "$from" = beside ] && continue
            tc filter add dev lo protocol ip parent 1: prio 1 \
                u32 match ip src "$from" match ip dst "$to" \
                flowid 1:3 || exit 1
        done <"$1"
    fi
    mv "$1" "$2"
done
"#;

/// Ends what [`silence`], [`keep_apart`] or [`slow`] did, if a scenario asked
/// for it.
pub(crate) fn hear_all(description: &Path) {
    if description.join(DONE).exists() {
        shape(description, "");
    }
}

/// Has the network described in `description` drop every packet between a
/// client and `silent`, and no others, and returns once it does.
pub(crate) fn silence(description: &Path, silent: &HashSet<SocketAddr>) {
    let lines = silent.iter().map(|relay| format!("{0} {0}\n", relay.ip()));
    shape(description, &lines.collect::<String>());
}

/// Does as [`silence`], and treats every other packet as `netem` says.
pub(crate) fn silence_beside(description: &Path, silent: &HashSet<SocketAddr>, netem: &str) {
    let lines = silent.iter().map(|relay| format!("{0} {0}\n", relay.ip()));
    let lines = lines.collect::<String>();
    shape(description, &format!("beside {netem}\n{lines}"));
}

/// Has it drop every packet that `relays` send to the destination.
pub(crate) fn keep_apart(description: &Path, relays: &[SocketAddr]) {
    let lines = relays
        .iter()
        .map(|relay| format!("{} {DESTINATION_IP}\n", relay.ip()));
    shape(description, &lines.collect::<String>());
}

/// Has it treat every packet as `netem` says, in the words of tc-netem(8).
pub(crate) fn slow(description: &Path, netem: &str) {
    shape(description, &format!("all {netem}\n"));
}

/// Has the machine lose the address of [`HOMES`] it has, if any, and gives it
/// the one numbered `number`, as when it moves to another network.
pub(crate) fn move_to(description: &Path, number: usize) {
    let (home, other) = (HOMES[number], HOMES[1 - number]);
    shape(description, &format!("at {home} {other}\n"));
}

fn shape(description: &Path, lines: &str) {
    let _ = std::fs::remove_file(description.join(DONE));
    let written = description.join("silent.new");
    std::fs::write(&written, lines).expect("written");
    std::fs::rename(&written, description.join(SILENT)).expect("renamed");
    wait_for(description, || {
        description.join(DONE).exists().then_some(())
    });
}

/// The file that shows the bridge at [`passing_bridge`] was cut off.
const CUT: &str = "cut";

/// Returns whether the bridge at [`passing_bridge`] was cut off, in the
/// network described in `description`.
pub(crate) fn is_cut(description: &Path) -> bool {
    description.join(CUT).exists()
}

/// Returns where the container's system asks for names.
pub(crate) fn system_resolver() -> SocketAddr {
    SocketAddr::new(SYSTEM_RESOLVER.into(), 53)
}

/// Returns the bridge's onion router port.
pub(crate) fn bridge() -> SocketAddr {
    SocketAddr::new(address(BRIDGE).into(), OR_PORT)
}

/// Returns the port that passes connections on to the bridge.
pub(crate) fn passing_bridge() -> SocketAddr {
    SocketAddr::new(address(BRIDGE).into(), PASSING_PORT)
}

/// Returns the bridge's obfs4 port.
pub(crate) fn obfs4_bridge() -> SocketAddr {
    SocketAddr::new(address(BRIDGE).into(), OBFS4_PORT)
}

/// Returns the port of the bridge's web server.
pub(crate) fn webtunnel_bridge() -> SocketAddr {
    SocketAddr::new(address(BRIDGE).into(), WEB_PORT)
}

/// Returns the address of the service that gives bridges.
pub(crate) fn service() -> SocketAddr {
    SocketAddr::new(address(BRIDGE).into(), SERVICE_PORT)
}

/// Starts the web server of meek that leads to the service that gives
/// bridges in place of a relay: the program does not tell them apart.
fn reflector(dir: &Path) -> Lifelong {
    let state = dir.join("reflector-state");
    lifelong(
        Command::new("env")
            .arg("TOR_PT_MANAGED_TRANSPORT_VER=1")
            .arg("TOR_PT_SERVER_TRANSPORTS=meek")
            .arg(format!(
                "TOR_PT_SERVER_BINDADDR=meek-{}:{REFLECTOR_PORT}",
                address(BRIDGE)
            ))
            .arg(format!("TOR_PT_ORPORT={}", service()))
            .arg(format!("TOR_PT_STATE_LOCATION={}", state.display()))
            .args([MEEK_SERVER, "--disable-tls"]),
        &dir.join("reflector.log"),
    )
}

/// Returns the resolvers that pass questions on to dnstt's server: over HTTPS,
/// over TLS and over UDP.
pub(crate) fn dnstt_resolvers() -> [SocketAddr; 3] {
    let at = |port| SocketAddr::new(address(BRIDGE).into(), port);
    [
        at(HTTPS_RESOLVER_PORT),
        at(TLS_RESOLVER_PORT),
        SocketAddr::new(RESOLVER.into(), 53),
    ]
}

/// Answers questions of the DNS over HTTP/1.1, for the web server in front of
/// it, and over TLS, by asking a server over UDP. Its arguments are the server's
/// address and port, its own two ports, and the certificate with its key.
const RESOLVES: &str = r#"
import asyncio, ssl, sys

server, port, http, tls, certificate, key = sys.argv[1:]

class Asked(asyncio.DatagramProtocol):
    def __init__(self):
        self.waiting = {}
    def datagram_received(self, data, _):
        waits = self.waiting.pop(data[:2], None)
        if waits and not waits.done():
            waits.set_result(data)

async def ask(question):
    # A socket of its own, so that no two questions share a number.
    loop = asyncio.get_running_loop()
    socket, asked = await loop.create_datagram_endpoint(Asked, remote_addr=(server, int(port)))
    try:
        answer = asked.waiting[question[:2]] = loop.create_future()
        socket.sendto(question)
        return await asyncio.wait_for(answer, 5)
    except asyncio.TimeoutError:
        return question[:2] + b"\x81\x82" + question[4:]
    finally:
        socket.close()

async def over_http(reader, writer):
    try:
        while True:
            head = (await reader.readuntil(b"\r\n\r\n")).lower()
            length = int(head.split(b"content-length:")[1].split(b"\r\n")[0])
            answer = await ask(await reader.readexactly(length))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                         b"Content-Length: %d\r\n\r\n" % len(answer) + answer)
    except (asyncio.IncompleteReadError, ConnectionError):
        writer.close()

async def over_tls(reader, writer):
    async def answer(question):
        answer = await ask(question)
        writer.write(len(answer).to_bytes(2, "big") + answer)
    running = set()
    try:
        while True:
            length = int.from_bytes(await reader.readexactly(2), "big")
            task = asyncio.create_task(answer(await reader.readexactly(length)))
            running.add(task)
            task.add_done_callback(running.discard)
    except (asyncio.IncompleteReadError, ConnectionError):
        writer.close()

async def main():
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate, key)
    await asyncio.start_server(over_http, server, int(http), backlog=512)
    await asyncio.start_server(over_tls, server, int(tls), ssl=context)
    await asyncio.Event().wait()

asyncio.run(main())
"#;

/// Starts dnstt's server, which passes what comes in questions of the DNS on
/// to the bridge, and a resolver that asks it.
fn dnstt(dir: &Path) -> [Lifelong; 2] {
    let [key, public] = ["dnstt.key", "dnstt.pub"].map(|file| dir.join(file));
    let made = Command::new("dnstt-server")
        .args(["-gen-key", "-privkey-file"])
        .arg(&key)
        .arg("-pubkey-file")
        .arg(&public)
        .output()
        .expect("dnstt-server, to make its key");
    assert!(made.status.success(), "{made:?}");
    let at = format!("{}:{DNSTT_PORT}", address(BRIDGE));
    let server = lifelong(
        Command::new("dnstt-server")
            .args(["-udp", &at, "-privkey-file"])
            .arg(&key)
            .args([DNSTT_DOMAIN, &bridge().to_string()]),
        &dir.join("dnstt-server.log"),
    );
    let written = dir.join("resolves.py");
    std::fs::write(&written, RESOLVES).expect("written");
    let resolver = lifelong(
        Command::new("python3")
            .arg(&written)
            .arg(address(BRIDGE).to_string())
            .args([DNSTT_PORT, HTTP_RESOLVER_PORT, TLS_RESOLVER_PORT].map(|port| port.to_string()))
            .args(["web/certificate.pem", "web/key.pem"].map(|file| dir.join(file))),
        &dir.join("resolves.log"),
    );
    [server, resolver]
}

/// Tells whoever asks by STUN (RFC 8489) the address it asks from, by an
/// XOR-MAPPED-ADDRESS alone. Its arguments are its own address and port.
const TELLS_ADDRESSES: &str = r#"
import socket, sys

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind((sys.argv[1], int(sys.argv[2])))
while True:
    asked, address = server.recvfrom(2048)
    if asked[:2] != b"\x00\x01" or len(asked) < 20:
        continue
    mask = asked[4:8]
    place = bytes(a ^ b for a, b in zip(socket.inet_aton(address[0]), mask))
    port = address[1] ^ int.from_bytes(mask[:2], "big")
    told = b"\x00\x20\x00\x08\x00\x01" + port.to_bytes(2, "big") + place
    server.sendto(b"\x01\x01\x00\x0c" + asked[4:20] + told, address)
"#;

/// Starts what snowflake needs besides its client: the broker, one volunteer,
/// and the server, which passes what comes from volunteers on to the bridge.
/// The volunteer has no service to learn from what kind of network it is on,
/// and the client is given to it all the same.
fn snowflake(dir: &Path, bridge_identity: &str) -> [Lifelong; 4] {
    let host = address(BRIDGE);
    let broker = format!("http://{host}:{BROKER_PORT}/");
    let relay = format!("ws://{host}:{SNOWFLAKE_PORT}/");
    let bridges = dir.join("snowflake-bridges.json");
    std::fs::write(
        &bridges,
        format!(
            r#"{{"displayName":"lab","webSocketAddress":"{relay}","fingerprint":"{bridge_identity}"}}"#
        ),
    )
    .expect("the broker's list of bridges");
    // Otherwise the broker has the volunteer ask so seldom that a client may
    // find none.
    let often = dir.join("snowflake-polls.json");
    std::fs::write(
        &often,
        r#"{"open_poll_interval":100,"moderate_poll_interval":100,"strict_poll_interval":100}"#,
    )
    .expect("how often volunteers ask");
    let written = dir.join("stun.py");
    std::fs::write(&written, TELLS_ADDRESSES).expect("written");
    let stun = lifelong(
        Command::new("python3")
            .arg(&written)
            .args([host.to_string(), STUN_PORT.to_string()]),
        &dir.join("stun.log"),
    );
    let servers = [
        lifelong(
            Command::new("snowflake-broker")
                .args(["-disable-tls", "-disable-geoip", "-addr"])
                .arg(format!("{host}:{BROKER_PORT}"))
                .arg("-bridge-list-path")
                .arg(&bridges)
                .arg("-poll-interval-filepath")
                .arg(&often),
            &dir.join("snowflake-broker.log"),
        ),
        lifelong(
            Command::new("env")
                .arg("TOR_PT_MANAGED_TRANSPORT_VER=1")
                .arg("TOR_PT_SERVER_TRANSPORTS=snowflake")
                .arg(format!(
                    "TOR_PT_SERVER_BINDADDR=snowflake-{host}:{SNOWFLAKE_PORT}"
                ))
                .arg(format!("TOR_PT_ORPORT={}", bridge()))
                .arg(format!(
                    "TOR_PT_STATE_LOCATION={}",
                    dir.join("snowflake-state").display()
                ))
                .args(["snowflake-server", "-disable-tls"]),
            &dir.join("snowflake-server.log"),
        ),
    ];
    // A volunteer that finds no server at first looks again after minutes.
    wait_for(dir, || {
        let said = std::fs::read_to_string(dir.join("snowflake-server.log")).ok()?;
        said.contains("SMETHODS DONE").then_some(())
    });
    let [broker_runs, server] = servers;
    [
        stun,
        broker_runs,
        server,
        lifelong(
            Command::new("snowflake-proxy")
                .args(["-keep-local-addresses", "-allow-non-tls-relay"])
                .args(["-allow-proxying-to-private-addresses"])
                .args(["-allowed-relay-hostname-pattern", "$"])
                .args(["-broker", &broker, "-relay", &relay])
                .args(["-stun", &format!("stun:{host}:{STUN_PORT}")])
                .args(["-nat-probe-server", &format!("http://{host}:9/")]),
            &dir.join("snowflake-proxy.log"),
        ),
    ]
}

/// Starts the bridge's web server, nginx, with a certificate that an
/// authority of its own vouches for. It is a website with nothing on it,
/// and passes a request for the secret path on to webtunnel, and others on
/// to meek, as an operator of such a bridge sets it up. At another port it
/// is the service that gives bridges, whose answers are files.
fn web_server(dir: &Path) -> Lifelong {
    let folder = dir.join("web");
    std::fs::create_dir_all(&folder).expect("the web server's folder");
    let script = format!(
        "make() {{ openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
         -noenc -days 3650 \"$@\"; }}\n\
         cd \"$0\" &&\n\
         make -subj '/CN=Authority of the lab' -keyout authority.key -out authority.pem &&\n\
         openssl x509 -in authority.pem -outform DER -out authority.der &&\n\
         make -subj '/CN={WEB_NAME}' -CA authority.pem -CAkey authority.key \
         -addext 'subjectAltName=DNS:{WEB_NAME},DNS:{SERVICE_NAME}' \
         -addext 'basicConstraints=critical,CA:FALSE' -keyout key.pem -out certificate.pem"
    );
    let made = Command::new("/bin/sh")
        .args(["-c", &script])
        .arg(&folder)
        .output()
        .expect("openssl, to make the web server's certificate");
    assert!(made.status.success(), "{made:?}");
    let at = address(BRIDGE);
    let configuration = format!(
        "user root;\n\
         worker_processes 1;\n\
         pid {folder}/pid;\n\
         events {{}}\n\
         http {{\n\
         access_log off;\n\
         log_format asked '$request';\n\
         server {{\n\
         listen {at}:{SERVICE_PORT} ssl;\n\
         ssl_certificate {folder}/certificate.pem;\n\
         ssl_certificate_key {folder}/key.pem;\n\
         root {folder}/service;\n\
         default_type application/json;\n\
         access_log {requests} asked;\n\
         error_page 405 =200 $uri;\n\
         }}\n\
         upstream resolver {{ server {at}:{HTTP_RESOLVER_PORT}; keepalive 512; }}\n\
         server {{\n\
         listen {at}:{HTTPS_RESOLVER_PORT} ssl;\n\
         http2 on;\n\
         ssl_certificate {folder}/certificate.pem;\n\
         ssl_certificate_key {folder}/key.pem;\n\
         location = /dns-query {{\n\
         proxy_pass http://resolver;\n\
         proxy_http_version 1.1;\n\
         proxy_set_header Connection \"\";\n\
         }}\n}}\n\
         server {{\n\
         listen {at}:{WEB_PORT} ssl;\n\
         ssl_certificate {folder}/certificate.pem;\n\
         ssl_certificate_key {folder}/key.pem;\n\
         location / {{ return 404; }}\n\
         location /snowflake/ {{ proxy_pass http://{at}:{BROKER_PORT}/; }}\n\
         location /bridge/ {{ proxy_pass http://{at}:{MEEK_PORT}/; }}\n\
         location /service/ {{ proxy_pass http://{at}:{REFLECTOR_PORT}/; }}\n\
         location = {WEBTUNNEL_PATH} {{\n\
         proxy_pass http://{at}:{WEBTUNNEL_PORT};\n\
         proxy_http_version 1.1;\n\
         proxy_set_header Upgrade $http_upgrade;\n\
         proxy_set_header Connection \"upgrade\";\n\
         proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
         }}\n}}\n}}\n",
        folder = folder.display(),
        requests = dir.join(REQUESTS).display()
    );
    let written = folder.join("nginx.conf");
    std::fs::write(&written, configuration).expect("the web server's configuration");
    lifelong(
        Command::new("nginx")
            .args(["-g", "daemon off;", "-c"])
            .arg(written),
        &folder.join("nginx.log"),
    )
}

/// Returns what a webtunnel bridge line pins the web server's certificate
/// by: the SHA-256 hash of the one it has, in Base64.
fn certificate_hash(dir: &Path) -> String {
    let hashed = Command::new("/bin/sh")
        .arg("-c")
        .arg(
            "openssl x509 -in \"$0\" -outform DER | openssl dgst -sha256 -binary | \
             openssl base64",
        )
        .arg(dir.join("web/certificate.pem"))
        .output()
        .expect("openssl, to hash a certificate");
    let hash = String::from_utf8(hashed.stdout).expect("Base64");
    assert_eq!(hash.trim().len(), 44, "{hash}");
    hash.trim().to_owned()
}

/// A directory authority and the identities of its keys.
struct Authority {
    node: u8,
    /// The node's folder.
    folder: PathBuf,
    /// The v3 identity, from its certificate.
    v3_identity: String,
    /// The RSA identity of its relay.
    rsa_identity: String,
}

impl Authority {
    /// Creates the keys of authority `node`: its v3 identity and
    /// certificate with `tor-gencert`, and its relay's keys with Tor.
    fn make(dir: &Path, node: u8) -> Self {
        let folder = node_folder(dir, node);
        let keys = folder.join("keys");
        std::fs::create_dir_all(&keys).expect("an authority's keys' folder");
        private(&folder);
        let mut gencert = Command::new("tor-gencert")
            .current_dir(&keys)
            .args([
                "--create-identity-key",
                "--passphrase-fd",
                "0",
                "-m",
                "12",
                "-a",
            ])
            .arg(format!("{}:{DIR_PORT}", address(node)))
            .args([
                "-i",
                "authority_identity_key",
                "-s",
                "authority_signing_key",
                "-c",
                "authority_certificate",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("tor-gencert, to make an authority's keys");
        // An empty passphrase.
        drop(gencert.stdin.take().map(|mut input| input.write_all(b"\n")));
        assert!(gencert.wait().expect("tor-gencert ran").success());
        let listed = Command::new("tor")
            .args(["--quiet", "--ignore-missing-torrc", "-f", "/dev/null"])
            .args(["--list-fingerprint", "--orport", "1", "--datadirectory"])
            .arg(&folder)
            .output()
            .expect("tor, to make a relay's keys");
        assert!(listed.status.success(), "{listed:?}");
        let certificate =
            std::fs::read_to_string(keys.join("authority_certificate")).expect("a certificate");
        let v3_identity = certificate
            .lines()
            .find_map(|line| line.strip_prefix("fingerprint "))
            .expect("the certificate's fingerprint")
            .trim()
            .to_owned();
        Self {
            node,
            v3_identity,
            rsa_identity: fingerprint(&folder).expect("the relay's fingerprint"),
            folder,
        }
    }

    /// Returns its `DirAuthority` line, for every node's torrc.
    fn dir_authority(&self) -> String {
        format!(
            "DirAuthority lab{} orport={OR_PORT} no-v2 v3ident={} {}:{DIR_PORT} {}",
            self.node,
            self.v3_identity,
            address(self.node),
            self.rsa_identity
        )
    }

    /// Returns its line in the network's description: its relay's address,
    /// its v3 identity, and its relay's RSA and Ed25519 identities, in the
    /// form `DirectoryAuthority::new` takes.
    fn line(&self) -> String {
        format!(
            "{}:{OR_PORT} {} {} {}",
            address(self.node),
            self.v3_identity,
            self.rsa_identity,
            ed25519_identity(&self.folder)
        )
    }
}

/// Returns the folder of node `node`.
fn node_folder(dir: &Path, node: u8) -> PathBuf {
    dir.join(format!("node{node}"))
}

/// A floor of two seconds on the circuit build timeout clients learn. On
/// loopback a hop takes about a millisecond, so after a hundred builds a
/// client's learned timeout falls to Tor's floor of 10 ms; the waits for
/// an onion service, scaled from it, then end before the service can act,
/// and jitter abandons ordinary builds until the session's guards are all
/// marked down. A real network's builds take hundreds of milliseconds,
/// which this floor stands for.
///
/// And clients spread their circuits over two entry relays, as the live
/// network asks of them.
const CONSENSUS: &str = "ConsensusParams cbtmintimeout=2000 guard-n-primary-guards-to-use=2";

/// Returns the torrc of node `node`, whose folder is `folder` in the lab's
/// folder `dir`. It holds Tor's settings for a testing network, voting
/// every twenty seconds so a consensus forms within a minute, and the
/// node's role.
fn torrc_of(node: u8, dir: &Path, folder: &Path, authorities: &[Authority]) -> String {
    let at = address(node);
    let mut torrc = format!(
        "TestingTorNetwork 1\n\
         DataDirectory {folder}\n\
         RunAsDaemon 0\n\
         Nickname lab{node}\n\
         ContactInfo lab\n\
         Log notice file {folder}/notice.log\n\
         SafeLogging 0\n\
         ShutdownWaitLength 0\n\
         SocksPort 0\n\
         AssumeReachable 1\n\
         TestingDirAuthVoteExit *\n\
         TestingDirAuthVoteGuard *\n\
         TestingDirAuthVoteHSDir *\n\
         V3AuthVotingInterval 20\n\
         V3AuthVoteDelay 4\n\
         V3AuthDistDelay 4\n\
         TestingV3AuthInitialVotingInterval 20\n\
         TestingV3AuthInitialVoteDelay 4\n\
         TestingV3AuthInitialDistDelay 4\n\
         V3AuthNIntervalsValid 3\n\
         Address {at}\n\
         OutboundBindAddress {at}\n\
         ORPort {at}:{OR_PORT}\n",
        folder = folder.display()
    );
    for authority in authorities {
        torrc.push_str(&authority.dir_authority());
        torrc.push('\n');
    }
    let role = if node <= AUTHORITIES {
        format!(
            "DirPort {at}:{DIR_PORT}\n\
             AuthoritativeDirectory 1\n\
             V3AuthoritativeDirectory 1\n\
             {CONSENSUS}\n\
             ExitPolicy reject *:*\n"
        )
    } else if node == BRIDGE {
        format!(
            "BridgeRelay 1\n\
             PublishServerDescriptor 0\n\
             ExitPolicy reject *:*\n\
             ServerTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n\
             ServerTransportListenAddr obfs4 {at}:{OBFS4_PORT}\n\
             ServerTransportPlugin webtunnel exec /usr/local/bin/webtunnel-server\n\
             ServerTransportListenAddr webtunnel {at}:{WEBTUNNEL_PORT}\n\
             ServerTransportOptions webtunnel url=https://{WEB_NAME}{WEBTUNNEL_PATH}\n\
             ServerTransportPlugin meek exec {MEEK_SERVER} --disable-tls\n\
             ServerTransportListenAddr meek {at}:{MEEK_PORT}\n\
             ExtORPort auto\n"
        )
    } else {
        format!(
            "ExitRelay 1\n\
             ExitPolicyRejectPrivate 0\n\
             ExitPolicy accept *:*\n\
             ServerDNSResolvConfFile {}\n\
             ServerDNSDetectHijacking 0\n",
            dir.join("resolv.conf").display()
        )
    };
    torrc + &role
}

/// Adds `address` to the container's loopback interface.
fn add_address(address: Ipv4Addr) {
    let added = Command::new("ip")
        .args(["address", "add"])
        .arg(format!("{address}/32"))
        .args(["dev", "lo"])
        .status()
        .expect("ip, to give the loopback interface the lab's addresses");
    assert!(
        added.success(),
        "{address} not added: run the lab with cargo xtask lab"
    );
}

/// Makes `folder` private to the user, as Tor requires of its data
/// directory. The lab runs only in its Linux container; on Windows it is
/// built and never run, so there this does nothing.
fn private(folder: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))
            .expect("a private folder");
    }
    #[cfg(not(unix))]
    let _ = folder;
}

/// Returns the RSA identity in the `fingerprint` file of the node in
/// `folder`.
fn fingerprint(folder: &Path) -> Option<String> {
    let written = std::fs::read_to_string(folder.join("fingerprint")).ok()?;
    Some(written.split_whitespace().nth(1)?.to_owned())
}

/// Returns the Ed25519 identity in the `fingerprint-ed25519` file of the
/// node in `folder`.
fn ed25519_identity(folder: &Path) -> String {
    let written = std::fs::read_to_string(folder.join("fingerprint-ed25519"))
        .expect("a relay's Ed25519 fingerprint");
    written
        .split_whitespace()
        .nth(1)
        .expect("the identity after the nickname")
        .to_owned()
}

/// Waits while the network forms, until `found` returns an answer.
fn wait_for<T>(dir: &Path, mut found: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(found) = found() {
            return found;
        }
        assert!(
            started.elapsed() < FORMING,
            "the lab's network did not form:\n{}",
            logs(dir)
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Returns the end of each node's log, for a network that did not form.
fn logs(dir: &Path) -> String {
    let mut all = String::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return all;
    };
    for entry in entries.flatten() {
        let log = entry.path().join("notice.log");
        if let Ok(text) = std::fs::read_to_string(&log) {
            let lines: Vec<&str> = text.lines().collect();
            let tail = lines[lines.len().saturating_sub(5)..].join("\n");
            let _ = writeln!(all, "{}:\n{tail}", log.display());
        }
    }
    all
}

/// A lab process, under the shell that stops it.
struct Lifelong {
    _shell: Child,
    /// The lab's end of the pipe; closing it stops the process.
    _lifeline: ChildStdin,
}

/// Starts `command` under a shell that stops it once the lab's end of a
/// pipe closes: when the handle is dropped, or when the lab ends in a way
/// no `Drop` sees. Its output goes to `log`.
fn lifelong(command: &mut Command, log: &Path) -> Lifelong {
    let program = command.get_program().to_owned();
    let arguments: Vec<_> = command.get_args().map(ToOwned::to_owned).collect();
    let log = std::fs::File::create(log).expect("a log");
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        // A background job gets /dev/null as standard input, so the job
        // that waits for the pipe to close reads a copy kept on fd 3.
        .arg(concat!(
            r#"exec 3<&0; "$0" "$@" 3<&- & running=$!; "#,
            r#"(read _ <&3; kill "$running") & exec 3<&-; wait "$running""#,
        ))
        .arg(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(log.try_clone().expect("the log"))
        .stderr(log)
        .spawn()
        .expect("a shell, to run the lab's processes");
    Lifelong {
        _lifeline: child.stdin.take().expect("its standard input"),
        _shell: child,
    }
}
