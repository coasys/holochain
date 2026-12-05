//! One conductor on an open net and a gated net at the same time.
//!
//! The open DNA uses the conductor default: a local bootstrap and relay with
//! no authentication. The gated DNA overrides only that space onto a second
//! local `kitsune2_bootstrap_srv` whose authentication hook turns relay
//! allowlisting on. The override carries bootstrap auth and leaves
//! `base64_relay_auth_material` unset, which is the fallback under test.
//!
//! Loopback hides whether that fallback was required. iroh connects directly
//! on one machine, so a gated space with bootstrap auth completes gossip even
//! when the relay websocket has no bearer token. Kitsune's own relay tests
//! avoid connectivity assertions for the same reason. The unit tests next to
//! `should_get_overrides_for_space_with_iroh_relay_url` are what prove the
//! per-space `auth_material_relay_base64` value. This test proves both spaces
//! can be installed on one conductor, and that a space with no credential
//! never calls the gated auth hook.

use std::time::Duration;

use base64::Engine;
use hdk::prelude::ExternIO;
use holochain::sweettest::*;
use holochain_conductor_api::conductor::SpaceNetworkOverride;
use holochain_types::prelude::*;
use holochain_wasm_test_utils::TestWasm;
use kitsune2_bootstrap_srv::{AuthConfig, BootstrapSrv, Config as BootstrapConfig};
use kitsune2_test_utils::auth::AuthHookServer;
use serde::{Deserialize, Serialize};

const GOSSIP_TIMEOUT: Duration = Duration::from_secs(180);
const SIGNAL_TIMEOUT: Duration = Duration::from_secs(20);

const AUTH_MATERIAL: &[u8] = b"gated-relay-auth-material";

#[derive(Serialize, Deserialize, Debug)]
struct SignalMessage {
    value: String,
}

struct GatedNet {
    hook: AuthHookServer,
    _server: BootstrapSrv,
    /// `http://127.0.0.1:<port>` with no path. Kitsune appends `/relay`.
    base_url: String,
    addr_marker: String,
    auth_b64: String,
}

struct ConductorPair {
    a: SweetConductor,
    b: SweetConductor,
    open_a: SweetCell,
    open_b: SweetCell,
    gated_a: SweetCell,
    gated_b: SweetCell,
    gated: GatedNet,
}

async fn spawn_gated_net() -> GatedNet {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let auth_b64 = base64::engine::general_purpose::STANDARD.encode(AUTH_MATERIAL);
    let hook = AuthHookServer::spawn(Some(AUTH_MATERIAL.to_vec()));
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
    GatedNet {
        hook,
        _server: server,
        base_url: format!("http://{addr}"),
        addr_marker: format!("127.0.0.1:{}", addr.port()),
        auth_b64,
    }
}

async fn bring_up(with_bootstrap_auth: bool) -> ConductorPair {
    let gated = spawn_gated_net().await;
    let open = SweetLocalRendezvous::new().await;

    let (open_dna, _, _) = SweetDnaFile::unique_from_test_wasms(vec![TestWasm::EmitSignal]).await;
    let (gated_dna, _, _) = SweetDnaFile::unique_from_test_wasms(vec![TestWasm::EmitSignal]).await;
    assert_ne!(
        open_dna.dna_hash(),
        gated_dna.dna_hash(),
        "the two spaces must be distinct"
    );

    let mut config = SweetConductorConfig::rendezvous(true);
    let space_key = holo_hash::DnaHashB64::from(gated_dna.dna_hash().clone()).to_string();
    config.network.space_overrides.insert(
        space_key,
        SpaceNetworkOverride {
            bootstrap_url: Some(url2::url2!("{}", gated.base_url)),
            relay_url: Some(url2::url2!("{}", gated.base_url)),
            base64_auth_material: with_bootstrap_auth.then(|| gated.auth_b64.clone()),
            // Unset on purpose: the actor must copy base64_auth_material.
            base64_relay_auth_material: None,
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
    }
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

/// Both spaces on one conductor see the other conductor and can signal it.
///
/// Relay auth is left unset so the actor falls back to bootstrap auth. Gossip
/// succeeding here does not prove the relay accepted that token; see the
/// module comment.
#[tokio::test(flavor = "multi_thread")]
async fn per_space_gated_relay_reaches_peer_in_both_spaces() {
    holochain_trace::test_run();
    let pair = bring_up(true).await;

    pair.a
        .require_initial_gossip_activity_for_cell(&pair.open_a, 1, GOSSIP_TIMEOUT)
        .await
        .expect("open space did not see its peer");
    pair.a
        .require_initial_gossip_activity_for_cell(&pair.gated_a, 1, GOSSIP_TIMEOUT)
        .await
        .unwrap_or_else(|err| {
            panic!(
                "{err}; gated auth-hook requests so far: {} (bootstrap auth alone is not relay auth)",
                pair.gated.hook.request_count()
            )
        });

    let gated_url = local_agent_url(&pair.a, &pair.gated_a).await;
    assert!(
        gated_url.contains(&pair.gated.addr_marker),
        "gated space announced {gated_url}, which is not the gated relay {}",
        pair.gated.addr_marker
    );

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
    assert!(
        pair.gated.hook.request_count() > 0,
        "gated bootstrap never saw an authenticate request"
    );
}

/// Same conductor, same two DNAs, but the gated override has no credential.
///
/// Join has already run by the time `bring_up` returns. A credential would
/// have called the auth hook. Loopback can still complete gated gossip, and
/// inserting the gated relay can replace the endpoint URL the open space
/// announces, so this test does not treat connectivity as the negative.
#[tokio::test(flavor = "multi_thread")]
async fn per_space_gated_relay_without_auth_presents_no_credential() {
    holochain_trace::test_run();
    let pair = bring_up(false).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        pair.gated.hook.request_count(),
        0,
        "a space with no credential presented authentication material"
    );
}
