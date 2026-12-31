//! Comprehensive security hardening tests covering all Critical, High, and Medium fixes:
//! - No `stream_key` leak in unauthenticated `GET /api/channel` (only revealed to valid admin bearer)
//! - Constant-time WHIP `POST`, `PATCH`, and `DELETE` auth enforcement
//! - Chat WebSocket & DataChannel Owner/Moderator impersonation blocked
//! - `POST /api/streams/{channel}/swarm/emit-test-chunk` gated behind `admin_token`
//! - Swarm per-peer session token required on `/ws/swarm`, `/swarm/heartbeat`, `ReportBadChunk`,
//!   and peer hijack prevention
//! - `POST /api/clips` requires authenticated session, never defaults to `"owner"`, and enforces
//!   per-IP sliding-window rate limiting
//! - WHEP per-session secret token returned on `POST /whep/{channel}` and enforced on
//!   `POST /api/whep/{id}/layer`, `PATCH /whep/{id}`, and `DELETE /whep/{id}`
//! - Ephemeral cryptographic secret generation when unset + Debug redaction
//! - `Content-Security-Policy` and security headers present on HTML and API responses
//! - WebSocket `max_message_size` (64 KiB) cap enforced

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use futures_util::{SinkExt, StreamExt};
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci_live_server::state::{CLIP_RATE_LIMIT_MAX, ct_eq_secret};
use rtci_live_server::{AppState, ServerConfig, build_router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;

const TEST_STREAM_KEY: &str = "super-secret-whip-key-9f8e7d";
const TEST_ADMIN_TOKEN: &str = "super-secret-admin-token-1a2b3c";

async fn test_state_and_router() -> (AppState, axum::Router) {
    let config = ServerConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        udp_addr: "127.0.0.1:0".parse().unwrap(),
        dc_udp_addr: "127.0.0.1:0".parse().unwrap(),
        rtmp_addr: None,
        srt_addr: None,
        channel: "live".to_owned(),
        stream_key: TEST_STREAM_KEY.to_owned(),
        admin_token: TEST_ADMIN_TOKEN.to_owned(),
        title: "Security Test Stream".to_owned(),
        category: "Security".to_owned(),
        ice_servers: Vec::new(),
        max_seed_peers: 2,
    };
    let (state, _driver, _dc_socket) = AppState::initialize(config).await.expect("init");
    let router = build_router(state.clone());
    (state, router)
}

async fn spawn_test_server() -> (SocketAddr, AppState, tokio::task::JoinHandle<()>) {
    let config = ServerConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        udp_addr: "127.0.0.1:0".parse().unwrap(),
        dc_udp_addr: "127.0.0.1:0".parse().unwrap(),
        rtmp_addr: None,
        srt_addr: None,
        channel: "live".to_owned(),
        stream_key: TEST_STREAM_KEY.to_owned(),
        admin_token: TEST_ADMIN_TOKEN.to_owned(),
        title: "Security WS Stream".to_owned(),
        category: "Security".to_owned(),
        ice_servers: Vec::new(),
        max_seed_peers: 2,
    };
    let (state, driver, dc_socket) = AppState::initialize(config).await.expect("init");
    state.spawn_background_tasks(driver, dc_socket);
    let router = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, state, handle)
}

fn make_whip_offer_sdp() -> String {
    let now = Instant::now();
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs().unwrap();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(now)
        .unwrap();
    let mut send_only = RTCRtpTransceiverInit::default();
    send_only.direction = RTCRtpTransceiverDirection::Sendonly;
    pc.add_transceiver_from_kind(RtpCodecKind::Video, Some(send_only.clone()))
        .unwrap();
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, Some(send_only))
        .unwrap();
    let offer = pc.create_offer(None).unwrap();
    pc.set_local_description(now, offer).unwrap();
    pc.local_description().unwrap().sdp
}

fn make_whep_offer_sdp() -> String {
    let now = Instant::now();
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs().unwrap();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(now)
        .unwrap();
    let mut recv_only = RTCRtpTransceiverInit::default();
    recv_only.direction = RTCRtpTransceiverDirection::Recvonly;
    pc.add_transceiver_from_kind(RtpCodecKind::Video, Some(recv_only.clone()))
        .unwrap();
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, Some(recv_only))
        .unwrap();
    let offer = pc.create_offer(None).unwrap();
    pc.set_local_description(now, offer).unwrap();
    pc.local_description().unwrap().sdp
}

fn make_dc_offer_sdp() -> String {
    let now = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new().build(now).unwrap();
    pc.create_data_channel("chat", None).unwrap();
    let offer = pc.create_offer(None).unwrap();
    pc.set_local_description(now, offer).unwrap();
    pc.local_description().unwrap().sdp
}

#[tokio::test]
async fn channel_endpoint_never_leaks_stream_key_unauthenticated() {
    let (_, app) = test_state_and_router().await;

    // 1. Unauthenticated GET /api/channel must NOT contain stream_key or whip_path
    let res = app
        .clone()
        .oneshot(Request::get("/api/channel").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let raw = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    let raw_str = std::str::from_utf8(&raw).unwrap();
    assert!(
        !raw_str.contains(TEST_STREAM_KEY),
        "stream_key must never appear in unauthenticated /api/channel response"
    );
    let json: Value = serde_json::from_slice(&raw).unwrap();
    assert!(json.get("whip_path").is_none());
    assert_eq!(json["snapshot"]["your_role"], "guest");

    // 2. Wrong admin token must also NOT reveal whip_path
    let bad = app
        .clone()
        .oneshot(
            Request::get("/api/channel")
                .header(header::AUTHORIZATION, "Bearer wrong-admin-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bad_raw = axum::body::to_bytes(bad.into_body(), 1 << 16)
        .await
        .unwrap();
    assert!(
        !std::str::from_utf8(&bad_raw)
            .unwrap()
            .contains(TEST_STREAM_KEY)
    );

    // 3. Valid admin token DOES receive whip_path and owner snapshot
    let admin = app
        .oneshot(
            Request::get("/api/channel")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let admin_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(admin.into_body(), 1 << 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(admin_json["whip_path"], format!("/whip/{TEST_STREAM_KEY}"));
    assert_eq!(admin_json["snapshot"]["your_role"], "owner");
}

#[tokio::test]
async fn whip_enforces_auth_on_post_patch_and_delete() {
    let (_, app) = test_state_and_router().await;
    let offer = make_whip_offer_sdp();

    // Unauthenticated POST to wrong key -> 401 (no stream_key oracle!)
    let post_wrong_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/whip/some-guess")
                .header(header::CONTENT_TYPE, "application/sdp")
                .body(Body::from(offer.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_wrong_unauth.status(), StatusCode::UNAUTHORIZED);

    // Wrong bearer token on POST -> 401
    let post_bad_token = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/whip/{TEST_STREAM_KEY}"))
                .header(header::CONTENT_TYPE, "application/sdp")
                .header(header::AUTHORIZATION, "Bearer wrong-key")
                .body(Body::from(offer.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_bad_token.status(), StatusCode::UNAUTHORIZED);

    // Valid POST -> 201 Created
    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/whip/{TEST_STREAM_KEY}"))
                .header(header::CONTENT_TYPE, "application/sdp")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_STREAM_KEY}"))
                .body(Body::from(offer))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let location = created
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let etag = created
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // Unauthenticated PATCH -> 401
    let patch_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(&location)
                .header(header::CONTENT_TYPE, "application/trickle-ice-sdpfrag")
                .header(header::IF_MATCH, &etag)
                .body(Body::from(
                    "a=ice-ufrag:u\r\na=ice-pwd:p\r\na=end-of-candidates\r\n",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_unauth.status(), StatusCode::UNAUTHORIZED);

    // Wrong bearer PATCH -> 401
    let patch_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(&location)
                .header(header::CONTENT_TYPE, "application/trickle-ice-sdpfrag")
                .header(header::IF_MATCH, &etag)
                .header(header::AUTHORIZATION, "Bearer wrong-key")
                .body(Body::from(
                    "a=ice-ufrag:u\r\na=ice-pwd:p\r\na=end-of-candidates\r\n",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_bad.status(), StatusCode::UNAUTHORIZED);

    // Unauthenticated DELETE -> 401 (publisher remains live)
    let del_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&location)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_unauth.status(), StatusCode::UNAUTHORIZED);

    // Wrong bearer DELETE -> 401
    let del_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&location)
                .header(header::AUTHORIZATION, "Bearer wrong-key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_bad.status(), StatusCode::UNAUTHORIZED);

    // Authenticated DELETE -> 200 OK
    let del_ok = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&location)
                .header(header::AUTHORIZATION, format!("Bearer {TEST_STREAM_KEY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn chat_ws_and_dc_block_owner_and_moderator_impersonation() {
    let (addr, state, handle) = spawn_test_server().await;

    // Appoint "mod_alice" as a real Moderator via ChatEngine
    {
        let mut chat = state.chat.lock().unwrap();
        let _ = chat.handle_mod_action(
            "owner",
            rtci_live_chat::ModAction::GrantRole {
                target: "mod_alice".into(),
                role: rtci_live_chat::Role::Moderator,
            },
            1_000,
        );
    }

    // Attempt to impersonate owner, OWNER, broadcaster, moderator, admin, and mod_alice on WS
    for spoofed in [
        "owner",
        "OWNER",
        "broadcaster",
        "moderator",
        "admin",
        "mod_alice",
        "MOD_ALICE",
    ] {
        let ws_url = format!("ws://{addr}/ws/chat/live?user_id={spoofed}&display_name=Spoofer");
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect ws");

        let snap_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("snap timeout")
            .unwrap()
            .unwrap();
        let snap: Value = match snap_msg {
            WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected text snapshot, got {other:?}"),
        };
        assert_eq!(
            snap["your_role"], "viewer",
            "unauthenticated caller requesting user_id={spoofed} must receive viewer role"
        );

        // Try executing a privileged mod command -> MUST be rejected with unauthorized
        ws.send(WsMessage::Text(
            json!({ "type": "mod_command", "action": "clear_chat" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let rej_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("rej timeout")
            .unwrap()
            .unwrap();
        let rej: Value = match rej_msg {
            WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected rejection text, got {other:?}"),
        };
        assert_eq!(rej["type"], "rejected");
        assert_eq!(rej["code"], "unauthorized");

        // Send a normal chat message and verify server assigned a fresh random viewer_<hex> ID
        ws.send(WsMessage::Text(
            json!({ "type": "send_chat", "text": "hello" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let chat_msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("chat timeout")
            .unwrap()
            .unwrap();
        let msg_json: Value = match chat_msg {
            WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected chat text, got {other:?}"),
        };
        assert_eq!(msg_json["type"], "chat_message");
        let assigned_uid = msg_json["user_id"].as_str().unwrap();
        assert!(
            assigned_uid.starts_with("viewer_"),
            "spoofed '{spoofed}' should be reassigned to viewer_<hex>, got '{assigned_uid}'"
        );
        let _ = ws.close(None).await;
    }

    // Authenticated WS admin with valid admin_token DOES bind to owner and CAN run mod commands
    let admin_url = format!("ws://{addr}/ws/chat/live?token={TEST_ADMIN_TOKEN}");
    let (mut admin_ws, _) = tokio_tungstenite::connect_async(&admin_url)
        .await
        .expect("connect admin ws");
    let admin_snap: Value = match admin_ws.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected admin snapshot, got {other:?}"),
    };
    assert_eq!(admin_snap["your_role"], "owner");
    let _ = admin_ws.close(None).await;

    // Unauthenticated POST /api/streams/live/dc?user_id=owner & mod_alice must NOT bind to privileged IDs
    let router = build_router(state.clone());
    for spoofed in ["owner", "mod_alice", "broadcaster"] {
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/streams/live/dc?user_id={spoofed}&display_name=Impostor"
                    ))
                    .header(header::CONTENT_TYPE, "application/sdp")
                    .body(Body::from(make_dc_offer_sdp()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let sess_tok = res
            .headers()
            .get("x-session-token")
            .expect("X-Session-Token")
            .to_str()
            .unwrap();
        let bound_uid = state
            .verify_viewer_session(sess_tok)
            .expect("valid viewer session");
        assert!(
            bound_uid.starts_with("viewer_"),
            "DC spoofed '{spoofed}' must be bound to viewer_<hex>, got '{bound_uid}'"
        );
    }

    // Owner's display name must remain intact
    assert_eq!(
        state
            .chat
            .lock()
            .unwrap()
            .user("owner")
            .unwrap()
            .display_name,
        "Streamer"
    );

    handle.abort();
}

#[tokio::test]
async fn emit_test_chunk_requires_admin_token() {
    let (_, app) = test_state_and_router().await;

    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/emit-test-chunk")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"count":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let wrong = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/emit-test-chunk")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer wrong-admin")
                .body(Body::from(r#"{"count":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let ok = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/emit-test-chunk")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_ADMIN_TOKEN}"))
                .body(Body::from(r#"{"count":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn swarm_session_tokens_prevent_hijack_and_forged_reports() {
    let (addr, state, handle) = spawn_test_server().await;
    let router = build_router(state.clone());

    // Register peer-a and peer-b
    let reg_a = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"peer_id": "peer-a", "user_id": "owner"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_a.status(), StatusCode::OK);
    let reg_a_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(reg_a.into_body(), 1 << 16)
            .await
            .unwrap(),
    )
    .unwrap();
    let token_a = reg_a_json["session_token"].as_str().unwrap().to_owned();
    assert_eq!(token_a.len(), 64);

    // Re-registering existing peer-a must fail with 409 Conflict (no peer hijack!)
    let hijack_reg = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"peer_id": "peer-a"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hijack_reg.status(), StatusCode::CONFLICT);

    let reg_b = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"peer_id": "peer-b"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_b.status(), StatusCode::OK);
    let reg_b_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(reg_b.into_body(), 1 << 16)
            .await
            .unwrap(),
    )
    .unwrap();
    let token_b = reg_b_json["session_token"].as_str().unwrap().to_owned();
    assert_ne!(token_a, token_b);

    // Heartbeat without token -> 401
    let hb_no_tok = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/heartbeat")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "peer_id": "peer-a",
                        "rtt_ms": 10,
                        "upload_kbps": 10000,
                        "stats": {
                            "rtt_ms": 10, "upload_kbps": 10000,
                            "p2p_chunks_rx": 10, "origin_chunks_rx": 0,
                            "p2p_chunks_tx": 10, "dropped_invalid": 0
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hb_no_tok.status(), StatusCode::UNAUTHORIZED);

    // Heartbeat for peer-a using peer-b's token -> 401
    let hb_wrong_tok = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/heartbeat")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-swarm-token", &token_b)
                .body(Body::from(
                    json!({
                        "peer_id": "peer-a",
                        "rtt_ms": 10,
                        "upload_kbps": 10000,
                        "stats": {
                            "rtt_ms": 10, "upload_kbps": 10000,
                            "p2p_chunks_rx": 10, "origin_chunks_rx": 0,
                            "p2p_chunks_tx": 10, "dropped_invalid": 0
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hb_wrong_tok.status(), StatusCode::UNAUTHORIZED);

    // Heartbeat for peer-a with valid token_a -> 200 OK
    let hb_ok = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/heartbeat")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-swarm-token", &token_a)
                .body(Body::from(
                    json!({
                        "peer_id": "peer-a",
                        "rtt_ms": 10,
                        "upload_kbps": 10000,
                        "stats": {
                            "rtt_ms": 10, "upload_kbps": 10000,
                            "p2p_chunks_rx": 10, "origin_chunks_rx": 0,
                            "p2p_chunks_tx": 10, "dropped_invalid": 0
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hb_ok.status(), StatusCode::OK);

    // /ws/swarm without token or with wrong token -> rejected (HTTP 401 before upgrade)
    let ws_no_tok =
        tokio_tungstenite::connect_async(&format!("ws://{addr}/ws/swarm/live?peer_id=peer-a"))
            .await;
    assert!(ws_no_tok.is_err(), "/ws/swarm without token must fail");

    let ws_wrong_tok = tokio_tungstenite::connect_async(&format!(
        "ws://{addr}/ws/swarm/live?peer_id=peer-a&token={token_b}"
    ))
    .await;
    assert!(
        ws_wrong_tok.is_err(),
        "/ws/swarm with another peer's token must fail"
    );

    // /ws/swarm with valid token_a connects cleanly
    let (mut ws_a, _) = tokio_tungstenite::connect_async(&format!(
        "ws://{addr}/ws/swarm/live?peer_id=peer-a&token={token_a}"
    ))
    .await
    .expect("valid swarm ws connect");

    // Drain initial assignment
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
        .await
        .expect("assignment timeout");

    // ReportBadChunk WITHOUT session_token -> rejected with error JSON
    ws_a.send(WsMessage::Text(
        json!({ "type": "report_bad_chunk", "suspect": "peer-b" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let err1 = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
        .await
        .expect("err1 timeout")
        .unwrap()
        .unwrap();
    let err1_json: Value = match err1 {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected error json, got {other:?}"),
    };
    assert_eq!(err1_json["type"], "error");

    // ReportBadChunk with WRONG session_token -> rejected with error JSON
    ws_a.send(WsMessage::Text(
        json!({
            "type": "report_bad_chunk",
            "suspect": "peer-b",
            "session_token": token_b
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    let err2 = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
        .await
        .expect("err2 timeout")
        .unwrap()
        .unwrap();
    let err2_json: Value = match err2 {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected error json, got {other:?}"),
    };
    assert_eq!(err2_json["type"], "error");

    // ReportBadChunk with VALID session_token -> accepted (no error frame)
    ws_a.send(WsMessage::Text(
        json!({
            "type": "report_bad_chunk",
            "suspect": "peer-b",
            "session_token": token_a
        })
        .to_string()
        .into(),
    ))
    .await
    .unwrap();
    // Follow with ping to verify no error was sent for the valid report.
    // The valid report may also trigger an asynchronous swarm rebalance
    // (`assignment`) frame before the `pong` arrives, so drain non-error
    // control frames until `pong`.
    ws_a.send(WsMessage::Text(
        json!({ "type": "ping" }).to_string().into(),
    ))
    .await
    .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let msg = tokio::time::timeout(remaining, ws_a.next())
            .await
            .expect("pong timeout")
            .unwrap()
            .unwrap();
        let msg_json: Value = match msg {
            WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
            other => panic!("expected json, got {other:?}"),
        };
        assert_ne!(
            msg_json["type"], "error",
            "valid report_bad_chunk must not return error: {msg_json}"
        );
        if msg_json["type"] == "pong" {
            break;
        }
    }

    let _ = ws_a.close(None).await;
    handle.abort();
}

#[tokio::test]
async fn clips_require_auth_never_default_to_owner_and_enforce_per_ip_rate_limit() {
    let (state, app) = test_state_and_router().await;

    // Seed synthetic GOP so DVR clip muxing succeeds
    {
        let mut dvr = state.dvr.lock().unwrap();
        dvr.inject_synthetic_gop(12);
    }

    // 1. Unauthenticated POST /api/clips -> 401 (even if body tries to claim owner)
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/clips")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "title": "Unauth", "user_id": "owner" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Authenticated viewer session creates clip -> created_by is viewer, NEVER "owner"
    let viewer_token = state.issue_viewer_session("viewer_alice".to_owned());
    let ip1: SocketAddr = "10.0.0.1:40000".parse().unwrap();
    let ip2: SocketAddr = "10.0.0.2:40000".parse().unwrap();

    for i in 0..CLIP_RATE_LIMIT_MAX {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/api/clips")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-session-token", &viewer_token)
            .body(Body::from(
                json!({ "title": format!("Clip {i}"), "user_id": "owner" }).to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(ip1));
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            res.status(),
            StatusCode::CREATED,
            "clip {i} within rate limit should succeed"
        );
    }

    // Verify NONE of the clips created by viewer_alice were attributed to "owner"
    {
        let chat = state.chat.lock().unwrap();
        assert_eq!(chat.clips().len(), CLIP_RATE_LIMIT_MAX);
        for clip in chat.clips() {
            assert_eq!(clip.created_by, "viewer_alice");
            assert_ne!(clip.created_by, "owner");
        }
    }

    // 3. Next request from same IP (ip1) hits per-IP rate limit -> 429 Too Many Requests
    let mut limited_req = Request::builder()
        .method(Method::POST)
        .uri("/api/clips")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-token", &viewer_token)
        .body(Body::from(json!({ "title": "Rate Limited" }).to_string()))
        .unwrap();
    limited_req.extensions_mut().insert(ConnectInfo(ip1));
    let limited_res = app.clone().oneshot(limited_req).await.unwrap();
    assert_eq!(limited_res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited_res.headers().contains_key(header::RETRY_AFTER));

    // 4. Request from a different IP (ip2) still succeeds!
    let mut ip2_req = Request::builder()
        .method(Method::POST)
        .uri("/api/clips")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-session-token", &viewer_token)
        .body(Body::from(json!({ "title": "Other IP" }).to_string()))
        .unwrap();
    ip2_req.extensions_mut().insert(ConnectInfo(ip2));
    let ip2_res = app.oneshot(ip2_req).await.unwrap();
    assert_eq!(ip2_res.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn whep_session_token_blocks_layer_tampering_and_session_teardown() {
    let (state, app) = test_state_and_router().await;

    // Start an external publisher so WHEP subscribe returns 201 Created immediately
    state.begin_external_ingest(rtci_live_server::IngestProtocol::Rtmp);

    let whep_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/whep/live")
                .header(header::CONTENT_TYPE, "application/sdp")
                .body(Body::from(make_whep_offer_sdp()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(whep_res.status(), StatusCode::CREATED);
    let location = whep_res
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let sid = location.rsplit('/').next().unwrap().to_owned();
    let whep_token = whep_res
        .headers()
        .get("x-whep-token")
        .expect("POST /whep/{channel} must return X-Whep-Token")
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(whep_token.len(), 64);

    // Layer switch without token -> 401
    let no_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/whep/{sid}/layer?rid=q"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_tok.status(), StatusCode::UNAUTHORIZED);

    // Layer switch with wrong token -> 401
    let bad_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/whep/{sid}/layer?rid=q"))
                .header("x-whep-token", "00000000000000000000000000000000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    // Layer switch with valid token -> 204 No Content
    let ok_layer = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/whep/{sid}/layer?rid=q"))
                .header("x-whep-token", &whep_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_layer.status(), StatusCode::NO_CONTENT);

    // DELETE WHEP session without token -> 401
    let del_no_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&location)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_no_tok.status(), StatusCode::UNAUTHORIZED);

    // DELETE WHEP session with valid token -> 200 OK
    let del_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&location)
                .header("x-whep-token", &whep_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_ok.status(), StatusCode::OK);

    // Token is revoked after DELETE -> subsequent layer call returns 401
    let after_del = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/whep/{sid}/layer?rid=f"))
                .header("x-whep-token", &whep_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_del.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ephemeral_secrets_redaction_csp_headers_and_ws_size_cap() {
    // 1. Ephemeral secret generation when unset
    let cfg1 = ServerConfig::default();
    let cfg2 = ServerConfig::default();
    assert_eq!(cfg1.stream_key.len(), 64);
    assert_eq!(cfg1.admin_token.len(), 64);
    assert_ne!(cfg1.stream_key, "dev-stream-key");
    assert_ne!(cfg1.admin_token, "dev-admin-token");
    assert_ne!(cfg1.stream_key, cfg2.stream_key);
    assert_ne!(cfg1.admin_token, cfg2.admin_token);
    assert_ne!(cfg1.stream_key, cfg1.admin_token);

    let (ephem, was_ephem) = ServerConfig::resolve_secret(None);
    assert!(was_ephem);
    assert_eq!(ephem.len(), 64);
    let (blank_ephem, was_blank_ephem) = ServerConfig::resolve_secret(Some("   ".to_owned()));
    assert!(was_blank_ephem);
    assert_eq!(blank_ephem.len(), 64);
    let (explicit, was_explicit_ephem) =
        ServerConfig::resolve_secret(Some("my-explicit-secret".to_owned()));
    assert!(!was_explicit_ephem);
    assert_eq!(explicit, "my-explicit-secret");

    // Debug output redacts secrets
    let debug_str = format!("{cfg1:?}");
    assert!(!debug_str.contains(&cfg1.stream_key));
    assert!(!debug_str.contains(&cfg1.admin_token));
    assert!(debug_str.contains("<redacted>"));

    // Constant-time helper rejects empty expected secrets and mismatched inputs
    assert!(!ct_eq_secret("", ""));
    assert!(!ct_eq_secret("abc", "abd"));
    assert!(!ct_eq_secret("abc", "abcd"));
    assert!(ct_eq_secret("secret-value", "secret-value"));

    // 2. CSP & security headers present on / and /api/channel
    let (_, app) = test_state_and_router().await;
    for path in ["/", "/api/channel", "/health"] {
        let res = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csp = res
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .expect("Content-Security-Policy header must be present")
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert_eq!(
            res.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            res.headers()
                .get(header::X_FRAME_OPTIONS)
                .unwrap()
                .to_str()
                .unwrap(),
            "DENY"
        );
    }

    // 3. WebSocket max_message_size (64 KiB) drops oversized message connections
    let (addr, _state, handle) = spawn_test_server().await;
    let (mut ws, _) =
        tokio_tungstenite::connect_async(&format!("ws://{addr}/ws/chat/live?user_id=captest"))
            .await
            .expect("connect ws");
    // Drain initial room snapshot
    let _ = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
    // Send a 70 KiB message (> 64 KiB limit)
    let oversized = "A".repeat(70 * 1024);
    let _ = ws.send(WsMessage::Text(oversized.into())).await;
    // Server must close/terminate the connection on oversized message
    let next_frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("server should close oversized ws");
    match next_frame {
        None | Some(Err(_)) | Some(Ok(WsMessage::Close(_))) => {}
        Some(Ok(other)) => panic!("expected WS close/error after >64KiB message, got {other:?}"),
    }
    handle.abort();
}
