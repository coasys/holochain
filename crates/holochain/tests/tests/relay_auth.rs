//! One conductor on an open net and a gated net at the same time.
//!
//! The open DNA uses the conductor default: a local bootstrap and relay with
//! no authentication. The gated DNA overrides only that space onto a second
//! local `kitsune2_bootstrap_srv` whose authentication hook turns relay
//! allowlisting on. The positive case leaves `base64_relay_auth_material`
//! unset so the conductor copies the bootstrap login onto that relay.
//!
//! Direct loopback would hide whether that credential was required. Before
//! `main`, when the test filter names these cases, the process re-execs into
//! a network namespace that drops IPv4 and IPv6 UDP and then drops root.
//! Relay websockets are TCP, so the only remaining path is the relay. The
//! re-exec needs `sudo -n`. A run that does not block UDP fails closed.
//!
//! Publishing a relay URL is not proof the credential was presented: kitsune
//! builds that URL even when it inserts the relay with no bearer. A TCP front
//! in front of the gated server counts `PUT /relay/keepalive`. Kitsune sends
//! that only after the actor copies `base64_relay_auth_material` into the
//! per-space iroh config. Bootstrap hook accepts use the same login bytes and
//! do not count. Websocket upgrades on the front are recorded beside that.

use std::ffi::CString;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use base64::Engine;
use hdk::prelude::ExternIO;
use holochain::sweettest::*;
use holochain_conductor_api::conductor::SpaceNetworkOverride;
use holochain_types::prelude::*;
use holochain_wasm_test_utils::TestWasm;
use kitsune2_bootstrap_srv::{AuthConfig, BootstrapSrv, Config as BootstrapConfig};
use serde::{Deserialize, Serialize};

const GOSSIP_TIMEOUT: Duration = Duration::from_secs(180);
const SIGNAL_TIMEOUT: Duration = Duration::from_secs(45);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(90);
const REJECTION_TIMEOUT: Duration = Duration::from_secs(60);
/// How long to keep watching the open space's advertised relay after gated
/// traffic. The kitsune watcher can replace it when the gated relay is added.
const OPEN_RELAY_WATCH: Duration = Duration::from_secs(5);

const AUTH_MATERIAL: &[u8] = b"gated-relay-auth-material";
const WRONG_RELAY_MATERIAL: &[u8] = b"wrong-relay-credential";

const UDP_BLOCKED_ENV: &str = "HC_RELAY_AUTH_UDP_BLOCKED";

unsafe extern "C" {
    static environ: *const *const c_char;
    fn execve(path: *const c_char, argv: *const *const c_char, envp: *const *const c_char)
        -> c_int;
    fn _exit(code: c_int) -> !;
}

#[cfg(target_os = "linux")]
#[used]
#[link_section = ".init_array.65535"]
static RELAY_AUTH_UDP_BLOCK: unsafe extern "C" fn() = block_direct_udp;

#[cfg(target_os = "linux")]
unsafe extern "C" fn block_direct_udp() {
    if std::env::var_os(UDP_BLOCKED_ENV).is_some() {
        return;
    }
    if !test_filter_selects_relay_auth() {
        return;
    }

    let script = r#"set -eu
trap 'echo relay-auth: failed to block direct UDP >&2' ERR
/usr/sbin/ip link set lo up
/usr/sbin/iptables -w -A OUTPUT -p udp -j DROP
/usr/sbin/iptables -w -A INPUT -p udp -j DROP
/usr/sbin/ip6tables -w -A OUTPUT -p udp -j DROP
/usr/sbin/ip6tables -w -A INPUT -p udp -j DROP
export HC_RELAY_AUTH_UDP_BLOCKED=1
exec /usr/sbin/runuser -u "$SUDO_USER" --preserve-environment -- "$@"
"#;
    let args: Vec<String> = std::env::args().collect();
    let mut owned = vec![
        CString::new("sudo").unwrap(),
        CString::new("-n").unwrap(),
        CString::new("-E").unwrap(),
        CString::new("unshare").unwrap(),
        CString::new("--net").unwrap(),
        CString::new("bash").unwrap(),
        CString::new("-c").unwrap(),
        CString::new(script).unwrap(),
        CString::new("bash").unwrap(),
    ];
    for arg in &args {
        owned.push(CString::new(arg.as_str()).unwrap());
    }
    let mut ptrs: Vec<*const c_char> = owned.iter().map(|arg| arg.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let sudo = CString::new("/usr/bin/sudo").unwrap();
    unsafe {
        execve(sudo.as_ptr(), ptrs.as_ptr(), environ);
        eprintln!(
            "relay-auth: netns re-exec failed: {}",
            std::io::Error::last_os_error()
        );
        _exit(1);
    }
}

fn test_filter_selects_relay_auth() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--list") {
        return false;
    }
    args.iter()
        .any(|arg| arg.contains("per_space_gated_relay") || arg.contains("relay_auth"))
}

fn assert_direct_udp_blocked() {
    assert!(
        std::env::var_os(UDP_BLOCKED_ENV).is_some(),
        "direct UDP is not blocked. These tests re-exec into a netns only when the \
         cargo filter contains per_space_gated_relay, and that re-exec needs sudo -n"
    );
    assert!(
        !udp_packet_delivered("127.0.0.1:0"),
        "IPv4 UDP between loopback sockets was delivered"
    );
    assert!(
        !udp_packet_delivered("[::1]:0"),
        "IPv6 UDP between loopback sockets was delivered"
    );
}

fn udp_packet_delivered(bind_addr: &str) -> bool {
    let recv = match std::net::UdpSocket::bind(bind_addr) {
        Ok(sock) => sock,
        Err(_) => return false,
    };
    recv.set_read_timeout(Some(Duration::from_millis(200)))
        .expect("udp timeout");
    let target = recv.local_addr().expect("udp local addr");
    let send = std::net::UdpSocket::bind(bind_addr).expect("udp send socket");
    let _ = send.send_to(b"x", target);
    let mut buf = [0u8; 8];
    recv.recv_from(&mut buf).is_ok()
}

#[derive(Serialize, Deserialize, Debug)]
struct SignalMessage {
    value: String,
}

/// Which relay credential the gated space override carries.
///
/// `Unset` is the production fallback. `Invalid` is the negative: `None`
/// would copy the valid bootstrap login, so the test has to name a wrong
/// credential explicitly.
enum RelayCredential {
    Unset,
    Invalid,
}

struct CountingHook {
    url: String,
    accepted: Arc<AtomicUsize>,
    rejected: Arc<AtomicUsize>,
    last_other: Arc<Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CountingHook {
    fn spawn() -> Self {
        let accepted = Arc::new(AtomicUsize::new(0));
        let rejected = Arc::new(AtomicUsize::new(0));
        let last_other = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").expect("auth hook bind");
        let url = format!("http://{}", listener.local_addr().expect("auth hook addr"));
        listener
            .set_nonblocking(true)
            .expect("auth hook nonblocking");

        let accepted_task = accepted.clone();
        let rejected_task = rejected.clone();
        let last_other_task = last_other.clone();
        let stop_task = stop.clone();
        let thread = std::thread::spawn(move || {
            while !stop_task.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        handle_auth_conn(sock, &accepted_task, &rejected_task, &last_other_task)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            url,
            accepted,
            rejected,
            last_other,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        self.url.clone()
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn rejected(&self) -> usize {
        self.rejected.load(Ordering::SeqCst)
    }

    async fn wait_for_rejection(&self, bound: Duration) -> bool {
        let deadline = std::time::Instant::now() + bound;
        loop {
            if self.rejected() > 0 {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for CountingHook {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn handle_auth_conn(
    mut sock: std::net::TcpStream,
    accepted: &AtomicUsize,
    rejected: &AtomicUsize,
    last_other: &Mutex<Vec<u8>>,
) {
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    sock.set_nonblocking(false).ok();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let body = loop {
        if buf.len() > 65_536 {
            return;
        }
        match sock.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return,
        }
        let Some(header_end) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]);
        let Some(len) = content_length(&headers) else {
            return;
        };
        let body_start = header_end + 4;
        if buf.len() < body_start + len {
            continue;
        }
        break buf[body_start..body_start + len].to_vec();
    };

    if body.as_slice() == AUTH_MATERIAL {
        let n = accepted.fetch_add(1, Ordering::SeqCst) + 1;
        let json = format!(r#"{{"authToken":"test-auth-token-{n}"}}"#);
        write_http(&mut sock, "200 OK", &json);
    } else if body.as_slice() == WRONG_RELAY_MATERIAL {
        rejected.fetch_add(1, Ordering::SeqCst);
        write_http(&mut sock, "401 Unauthorized", "Unauthorized");
    } else {
        *last_other.lock().expect("auth hook lock") = body;
        write_http(&mut sock, "401 Unauthorized", "Unauthorized");
    }
}

fn content_length(headers: &str) -> Option<usize> {
    headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

fn write_http(sock: &mut std::net::TcpStream, status: &str, body: &str) {
    let bytes = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(bytes.as_bytes());
    let _ = sock.flush();
}

/// TCP front in front of the gated bootstrap and relay.
///
/// Kitsune publishes a relay URL even when `do_insert_relay` is given no
/// auth material, and the shared open relay can still carry the bytes.
/// `PUT /relay/keepalive` and a bearer on `GET /relay` are the requests that
/// exist only when the per-space credential was copied onto the iroh module.
struct RelayFront {
    url: String,
    keepalives: Arc<AtomicUsize>,
    bearer_upgrades: Arc<AtomicUsize>,
    plain_upgrades: Arc<AtomicUsize>,
    /// First line of each request, capped. No headers, so tokens stay out.
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl RelayFront {
    fn spawn(upstream: std::net::SocketAddr) -> Self {
        let upstream = connectable(upstream);
        let keepalives = Arc::new(AtomicUsize::new(0));
        let bearer_upgrades = Arc::new(AtomicUsize::new(0));
        let plain_upgrades = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let listener = TcpListener::bind("127.0.0.1:0").expect("relay front bind");
        let url = format!(
            "http://{}",
            listener.local_addr().expect("relay front addr")
        );
        listener
            .set_nonblocking(true)
            .expect("relay front nonblocking");

        let keepalives_task = keepalives.clone();
        let bearer_task = bearer_upgrades.clone();
        let plain_task = plain_upgrades.clone();
        let seen_task = seen.clone();
        let stop_task = stop.clone();
        let thread = std::thread::spawn(move || {
            while !stop_task.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((sock, _)) => spawn_front_conn(
                        sock,
                        upstream,
                        keepalives_task.clone(),
                        bearer_task.clone(),
                        plain_task.clone(),
                        seen_task.clone(),
                    ),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            url,
            keepalives,
            bearer_upgrades,
            plain_upgrades,
            seen,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        self.url.clone()
    }

    fn keepalives(&self) -> usize {
        self.keepalives.load(Ordering::SeqCst)
    }

    fn bearer_upgrades(&self) -> usize {
        self.bearer_upgrades.load(Ordering::SeqCst)
    }

    fn plain_upgrades(&self) -> usize {
        self.plain_upgrades.load(Ordering::SeqCst)
    }

    fn summary(&self) -> String {
        let seen = self
            .seen
            .lock()
            .map(|lines| lines.join(" | "))
            .unwrap_or_else(|err| err.into_inner().join(" | "));
        format!(
            "keepalives={} bearer_upgrades={} plain_upgrades={} seen=[{seen}]",
            self.keepalives(),
            self.bearer_upgrades(),
            self.plain_upgrades()
        )
    }
}

impl Drop for RelayFront {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn connectable(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        }
        _ => addr,
    }
}

fn spawn_front_conn(
    mut client: std::net::TcpStream,
    upstream: std::net::SocketAddr,
    keepalives: Arc<AtomicUsize>,
    bearer_upgrades: Arc<AtomicUsize>,
    plain_upgrades: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<String>>>,
) {
    client.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if buf.len() > 65_536 {
            return;
        }
        match client.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
                    break pos;
                }
            }
            Err(_) => return,
        }
    };
    classify_relay_request(
        &buf[..header_end],
        &keepalives,
        &bearer_upgrades,
        &plain_upgrades,
        &seen,
    );
    client.set_read_timeout(None).ok();
    let mut server = match std::net::TcpStream::connect(upstream) {
        Ok(sock) => sock,
        Err(_) => return,
    };
    if server.write_all(&buf).is_err() {
        return;
    }
    let Ok(mut client_back) = client.try_clone() else {
        return;
    };
    let Ok(mut server_back) = server.try_clone() else {
        return;
    };
    // `try_clone` keeps the TCP connection open until every duplicate is
    // dropped. Shut the write side down on EOF or a conductor drop waits
    // forever for the other direction.
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut client, &mut server);
        let _ = server.shutdown(std::net::Shutdown::Write);
    });
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut server_back, &mut client_back);
        let _ = client_back.shutdown(std::net::Shutdown::Write);
    });
}

fn classify_relay_request(
    head: &[u8],
    keepalives: &AtomicUsize,
    bearer_upgrades: &AtomicUsize,
    plain_upgrades: &AtomicUsize,
    seen: &Mutex<Vec<String>>,
) {
    let text = String::from_utf8_lossy(head);
    let first = text.lines().next().unwrap_or("");
    if let Ok(mut lines) = seen.lock() {
        if lines.len() < 32 {
            lines.push(first.to_string());
        }
    }
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("").split('?').next().unwrap_or("");
    if method == "PUT" && path == "/relay/keepalive" {
        keepalives.fetch_add(1, Ordering::SeqCst);
        return;
    }
    if method == "GET" && (path == "/relay" || path == "/relay/") {
        let bearer = text.lines().any(|line| {
            let Some((name, value)) = line.split_once(':') else {
                return false;
            };
            name.eq_ignore_ascii_case("authorization")
                && value.to_ascii_lowercase().contains("bearer ")
        });
        if bearer {
            bearer_upgrades.fetch_add(1, Ordering::SeqCst);
        } else {
            plain_upgrades.fetch_add(1, Ordering::SeqCst);
        }
    }
}

struct GatedNet {
    hook: CountingHook,
    front: RelayFront,
    _server: BootstrapSrv,
    /// `http://127.0.0.1:<port>` with no path. Kitsune appends the peer id.
    /// This is the front door, not the bootstrap process's own socket.
    base_url: String,
    addr_marker: String,
    auth_b64: String,
    wrong_relay_b64: String,
}

struct ConductorPair {
    a: SweetConductor,
    b: SweetConductor,
    open_a: SweetCell,
    open_b: SweetCell,
    gated_a: SweetCell,
    gated_b: SweetCell,
    gated: GatedNet,
    open_addr_marker: String,
}

async fn spawn_gated_net() -> GatedNet {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let auth_b64 = base64::engine::general_purpose::STANDARD.encode(AUTH_MATERIAL);
    let wrong_relay_b64 = base64::engine::general_purpose::STANDARD.encode(WRONG_RELAY_MATERIAL);
    let hook = CountingHook::spawn();
    let hook_url = hook.url();
    // BootstrapSrv::new builds its own runtime and must not run on the test runtime.
    let server = tokio::task::spawn_blocking(move || {
        BootstrapSrv::new(BootstrapConfig {
            auth: AuthConfig {
                authentication_hook_server: Some(hook_url),
                ..AuthConfig::default()
            },
            ..BootstrapConfig::testing()
        })
    })
    .await
    .expect("gated bootstrap thread")
    .expect("gated bootstrap server");
    let addr = *server.listen_addrs().first().expect("gated listen addr");
    let front = RelayFront::spawn(addr);
    let base_url = front.url();
    GatedNet {
        hook,
        front,
        _server: server,
        addr_marker: socket_marker(&base_url),
        base_url,
        auth_b64,
        wrong_relay_b64,
    }
}

async fn bring_up(relay_credential: RelayCredential) -> ConductorPair {
    let gated = spawn_gated_net().await;
    let open = SweetLocalRendezvous::new().await;
    let open_addr_marker = socket_marker(open.relay_addr());

    let (open_dna, _, _) = SweetDnaFile::unique_from_test_wasms(vec![TestWasm::EmitSignal]).await;
    let (gated_dna, _, _) = SweetDnaFile::unique_from_test_wasms(vec![TestWasm::EmitSignal]).await;
    assert_ne!(
        open_dna.dna_hash(),
        gated_dna.dna_hash(),
        "the two spaces must be distinct"
    );

    let mut config = SweetConductorConfig::rendezvous(true);
    let space_key = holo_hash::DnaHashB64::from(gated_dna.dna_hash().clone()).to_string();
    let base64_relay_auth_material = match relay_credential {
        // Unset on purpose: the conductor copies base64_auth_material only
        // because this relay URL is the one configured next to it.
        RelayCredential::Unset => None,
        // None would take that fallback and present the valid login.
        RelayCredential::Invalid => Some(gated.wrong_relay_b64.clone()),
    };
    config.network.space_overrides.insert(
        space_key,
        SpaceNetworkOverride {
            bootstrap_url: Some(url2::url2!("{}", gated.base_url)),
            relay_url: Some(url2::url2!("{}", gated.base_url)),
            base64_auth_material: Some(gated.auth_b64.clone()),
            base64_relay_auth_material,
        },
    );

    let mut a = SweetConductor::from_config_rendezvous(config.clone(), open.clone()).await;
    let mut b = SweetConductor::from_config_rendezvous(config, open).await;

    let (open_a,) = a
        .setup_app("open", std::slice::from_ref(&open_dna))
        .await
        .unwrap()
        .into_tuple();
    let (gated_a,) = a
        .setup_app("gated", std::slice::from_ref(&gated_dna))
        .await
        .unwrap()
        .into_tuple();
    let (open_b,) = b
        .setup_app("open", std::slice::from_ref(&open_dna))
        .await
        .unwrap()
        .into_tuple();
    let (gated_b,) = b
        .setup_app("gated", std::slice::from_ref(&gated_dna))
        .await
        .unwrap()
        .into_tuple();

    ConductorPair {
        a,
        b,
        open_a,
        open_b,
        gated_a,
        gated_b,
        gated,
        open_addr_marker,
    }
}

fn socket_marker(url: &str) -> String {
    url.split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url)
        .trim_end_matches('/')
        .to_string()
}

/// `socket` is `host:port`. A longer port that merely starts with those
/// digits does not count.
fn url_has_socket(agent_url: &str, socket: &str) -> bool {
    agent_url.match_indices(socket).any(|(index, _)| {
        match agent_url.as_bytes().get(index + socket.len()) {
            Some(byte) => !byte.is_ascii_digit(),
            None => true,
        }
    })
}

async fn local_agent_url(conductor: &SweetConductor, cell: &SweetCell) -> String {
    let want = cell.agent_pubkey().to_k2_agent();
    let infos = conductor
        .get_agent_infos(Some(vec![cell.dna_hash().clone()]))
        .await
        .expect("agent infos");
    infos
        .iter()
        .find_map(|info| {
            let agent_info = info.get_agent_info();
            if agent_info.agent == want {
                agent_info.url.as_ref().map(|url| url.as_str().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| format!("no local url in {infos:?}"))
}

async fn connection_count_asserting_relay_only(conductor: &SweetConductor) -> usize {
    let stats = conductor
        .raw_handle()
        .dump_network_stats()
        .await
        .expect("network stats");
    for conn in &stats.transport_stats.connections {
        assert!(
            !conn.is_direct,
            "a transport connection is direct, so this run did not stay on the relay: {stats:?}"
        );
    }
    stats.transport_stats.connections.len()
}

async fn expect_signal(
    from: &SweetConductor,
    from_cell: &SweetCell,
    to: &SweetConductor,
    to_cell: &SweetCell,
    app_id: &str,
    value: &str,
) {
    let mut rx = to.subscribe_to_app_signals(app_id.to_string());
    let _: () = from
        .call(
            &from_cell.zome(TestWasm::EmitSignal),
            "signal_others",
            RemoteSignal {
                agents: vec![to_cell.agent_pubkey().clone()],
                signal: ExternIO::encode(SignalMessage {
                    value: value.to_string(),
                })
                .unwrap(),
            },
        )
        .await;

    let deadline = std::time::Instant::now() + SIGNAL_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "no {value:?} signal on {app_id} within {SIGNAL_TIMEOUT:?}"
        );
        let signal = tokio::time::timeout(remaining, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("no {value:?} signal on {app_id} within {SIGNAL_TIMEOUT:?}"))
            .unwrap_or_else(|err| panic!("signal channel closed on {app_id}: {err}"));
        if let Signal::App { signal, .. } = signal {
            let message: SignalMessage = signal.into_inner().decode().unwrap();
            if message.value == value {
                return;
            }
        }
    }
}

/// `PUT /relay/keepalive` is awaited inside kitsune before it publishes the
/// relay URL, and only when the per-space credential was copied onto the
/// iroh module. A positive run therefore returns on the first look. An
/// unauthenticated insert still publishes the URL and leaves the count at
/// zero. The websocket upgrade is recorded, not required: this iroh client
/// did not send `GET /relay` through the same front.
async fn assert_gated_relay_presented_credential(gated: &GatedNet) {
    let bound = Duration::from_secs(15);
    let deadline = std::time::Instant::now() + bound;
    loop {
        if gated.front.keepalives() > 0 {
            println!("gated relay front: {}", gated.front.summary());
            return;
        }
        if std::time::Instant::now() >= deadline {
            panic!(
                "gated relay got no keepalive ({}); hook accepted {} rejected {}. \
                 Bootstrap accepts are not relay auth. Removing the actor copy onto \
                 auth_material_relay_base64 leaves keepalives at zero",
                gated.front.summary(),
                gated.hook.accepted(),
                gated.hook.rejected()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Both spaces on one conductor see the other conductor and can signal it,
/// with UDP blocked so the path is the relay.
///
/// Relay auth is left unset so the conductor falls back to bootstrap auth.
/// Removing the actor line that copies `base64_relay_auth_material` into
/// `auth_material_relay_base64` leaves keepalive and bearer upgrades at zero.
/// The advertised URL can still name the gated relay: kitsune publishes it
/// for an unauthenticated insert.
#[tokio::test(flavor = "multi_thread")]
async fn per_space_gated_relay_reaches_peer_in_both_spaces() {
    holochain_trace::test_run();
    assert_direct_udp_blocked();
    let pair = bring_up(RelayCredential::Unset).await;

    pair.a
        .require_initial_gossip_activity_for_cell(&pair.open_a, 1, GOSSIP_TIMEOUT)
        .await
        .expect("open space did not see its peer");
    pair.a
        .require_initial_gossip_activity_for_cell(&pair.gated_a, 1, GOSSIP_TIMEOUT)
        .await
        .unwrap_or_else(|err| {
            panic!(
                "{err}; gated auth accepted {} rejected {} (bootstrap auth alone is not relay auth)",
                pair.gated.hook.accepted(),
                pair.gated.hook.rejected()
            )
        });

    let gated_url = local_agent_url(&pair.a, &pair.gated_a).await;
    assert!(
        url_has_socket(&gated_url, &pair.gated.addr_marker),
        "gated space announced {gated_url}, which is not the gated relay {}",
        pair.gated.addr_marker
    );
    assert_gated_relay_presented_credential(&pair.gated).await;

    expect_signal(
        &pair.a,
        &pair.open_a,
        &pair.b,
        &pair.open_b,
        "open",
        "open-hello",
    )
    .await;
    expect_signal(
        &pair.a,
        &pair.gated_a,
        &pair.b,
        &pair.gated_b,
        "gated",
        "gated-hello",
    )
    .await;

    let connections = connection_count_asserting_relay_only(&pair.a).await
        + connection_count_asserting_relay_only(&pair.b).await;
    assert!(
        connections > 0,
        "signalled with no transport connection recorded"
    );
    println!(
        "gated relay front after signal: {}",
        pair.gated.front.summary()
    );
    assert!(
        pair.gated.hook.accepted() > 0,
        "gated auth hook never accepted the bootstrap login"
    );

    // After the gated relay is on the shared endpoint, kitsune 0.5.4 can
    // publish that relay to spaces that did not opt into it.
    let watch_deadline = std::time::Instant::now() + OPEN_RELAY_WATCH;
    loop {
        let open_url = local_agent_url(&pair.a, &pair.open_a).await;
        println!("open agent url: {open_url}");
        println!("gated agent url: {gated_url}");
        assert!(
            !url_has_socket(&open_url, &pair.gated.addr_marker),
            "open space advertised the gated relay after gated setup: {open_url}; {}",
            pair.gated.front.summary()
        );
        assert!(
            url_has_socket(&open_url, &pair.open_addr_marker),
            "open space advertised {open_url}, not its conductor relay {}",
            pair.open_addr_marker
        );
        if std::time::Instant::now() >= watch_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Bootstrap auth stays valid. The relay is given a different, wrong
/// credential, because leaving the relay field unset copies the bootstrap
/// login. Discovery must still succeed. The relay hook rejects the wrong
/// credential and the gated signal does not arrive.
#[tokio::test(flavor = "multi_thread")]
async fn per_space_gated_relay_rejects_invalid_credential_without_signal() {
    holochain_trace::test_run();
    assert_direct_udp_blocked();
    let pair = bring_up(RelayCredential::Invalid).await;

    let (discovered, rejected) = tokio::join!(
        pair.a.wait_for_peer_visible(
            [pair.gated_b.agent_pubkey().clone()],
            Some(pair.gated_a.cell_id().clone()),
            DISCOVERY_TIMEOUT,
        ),
        pair.gated.hook.wait_for_rejection(REJECTION_TIMEOUT),
    );
    discovered.unwrap_or_else(|err| {
        panic!(
            "bootstrap auth did not make the gated peer visible ({err}); accepted {} rejected {}",
            pair.gated.hook.accepted(),
            pair.gated.hook.rejected()
        )
    });
    assert!(
        rejected,
        "relay credential was not rejected; accepted {} rejected {} last other {:?}",
        pair.gated.hook.accepted(),
        pair.gated.hook.rejected(),
        pair.gated.hook.last_other.lock().expect("hook lock")
    );
    assert!(
        pair.gated.hook.accepted() > 0,
        "bootstrap login was never accepted"
    );

    let gated_url = local_agent_url(&pair.a, &pair.gated_a).await;
    let open_url = local_agent_url(&pair.a, &pair.open_a).await;
    println!("negative gated agent url: {gated_url}");
    println!("negative open agent url: {open_url}");
    println!(
        "negative markers open={} gated={}",
        pair.open_addr_marker, pair.gated.addr_marker
    );

    let mut rx = pair.b.subscribe_to_app_signals("gated".to_string());
    let send_result = pair
        .a
        .call_fallible::<_, ()>(
            &pair.gated_a.zome(TestWasm::EmitSignal),
            "signal_others",
            RemoteSignal {
                agents: vec![pair.gated_b.agent_pubkey().clone()],
                signal: ExternIO::encode(SignalMessage {
                    value: "gated-denied".to_string(),
                })
                .unwrap(),
            },
        )
        .await;

    let deadline = std::time::Instant::now() + SIGNAL_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(Signal::App { signal, .. })) => {
                let message: SignalMessage = signal.into_inner().decode().unwrap();
                let stats = pair
                    .a
                    .raw_handle()
                    .dump_network_stats()
                    .await
                    .expect("network stats");
                let paths: Vec<bool> = stats
                    .transport_stats
                    .connections
                    .iter()
                    .map(|conn| conn.is_direct)
                    .collect();
                assert_ne!(
                    message.value, "gated-denied",
                    "gated signal arrived after the relay rejected the credential; send={send_result:?}; \
                     gated_url={gated_url}; open_url={open_url}; open_marker={}; gated_marker={}; \
                     connection_is_direct={paths:?}; {}",
                    pair.open_addr_marker,
                    pair.gated.addr_marker,
                    pair.gated.front.summary()
                );
            }
            Ok(Ok(_)) => continue,
            Ok(Err(_)) | Err(_) => break,
        }
    }
}
