mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::rbac::{
    self, ActorAssertion, AssertionError, AssertionExpectation, Grant, Permission,
    PluginActionClaim, ReplayCache, Role, Scope, TargetScope, effective_action_policy,
};
use sunrise_panel::state::AppState;
use sunrise_panel::wire;
use sunrise_panel::wire::{
    ActionInput, ActionKind, ActionRequest, AnnouncementScope, ContainerRef, CronActionKind,
    DangerLevel, LifecycleOp, ModerationOp, NewItemStack, SlotEdit, SlotExpectation,
};

const PLAYER_ID: &str = "018f9f64-4e7a-7c1a-9f0d-111111111111";
const ORIGIN_OK: &str = "http://127.0.0.1:8787";

fn bearer_token(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("test", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
}

fn player_inventory() -> ContainerRef {
    ContainerRef::PlayerInventory {
        player_id: PLAYER_ID.into(),
    }
}

fn inventory_request(expected_revision: u64, idem: &str, new_item: bool) -> Value {
    let target = json!({
        "kind": "container",
        "server_id": "smp-main",
        "container": {"kind": "player_inventory", "player_id": PLAYER_ID}
    });
    let edit = if new_item {
        json!({
            "index": 0,
            "expected": {"kind": "empty"},
            "new_item": {"item_id": "minecraft:diamond", "count": 1, "nbt_snbt": "{Count:1}"}
        })
    } else {
        json!({
            "index": 1,
            "expected": {"kind": "item", "item_id": "minecraft:diamond_sword", "count": 2, "nbt_sha256": "00"}
        })
    };
    json!({
        "schema_version": 1,
        "panel_id": "invsee.player",
        "action_id": "edit_slots",
        "kind": "inventory_slot_edit",
        "target": target,
        "expected_revision": expected_revision,
        "idempotency_key": idem,
        "reason": "Removed duplicated stack confirmed in audit #a91",
        "input": {
            "kind": "inventory_slot_edit",
            "container": {"kind": "player_inventory", "player_id": PLAYER_ID},
            "edits": [edit]
        }
    })
}

fn post_request(
    uri: &str,
    body: &Value,
    bearer: Option<&str>,
    cookie: Option<&str>,
    csrf: Option<&str>,
    origin: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1")
        .header(CONTENT_TYPE, "application/json");
    if let Some(b) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {b}"));
    }
    if let Some(c) = cookie {
        builder = builder.header(COOKIE, c);
    }
    if let Some(c) = csrf {
        builder = builder.header("x-sunrise-csrf", c);
    }
    if let Some(o) = origin {
        builder = builder.header(ORIGIN, o);
    }
    let mut req = builder.body(Body::from(body.to_string())).expect("request");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

async fn send_action(
    app: &axum::Router,
    panel_action: &str,
    body: &Value,
    bearer: Option<&str>,
) -> (StatusCode, Value) {
    let uri = format!("/api/v1/panels/{}", panel_action);
    let (status, _, text) = send(app, post_request(&uri, body, bearer, None, None, None)).await;
    let json = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, json)
}

fn mod_request(
    op: &str,
    kind: &str,
    server_id: &str,
    expected: u64,
    idem: &str,
    reason: Option<&str>,
) -> Value {
    json!({
        "schema_version": 1,
        "panel_id": "moderation.panel",
        "action_id": "moderate",
        "kind": kind,
        "target": {"kind": "player", "server_id": server_id, "player_id": PLAYER_ID},
        "expected_revision": expected,
        "idempotency_key": idem,
        "reason": reason,
        "input": {
            "kind": "moderation",
            "player_id": PLAYER_ID,
            "op": op,
            "duration_secs": if op == "tempban" { Some(3600) } else { None }
        }
    })
}

#[test]
fn e1b_rbac_matrix_scopes_and_critical_nodes() {
    let grants = |role, scope: TargetScope| Grant {
        role,
        scope: scope.as_scope(),
    };
    // Viewer allowed reads, denied writes.
    let viewer = [Grant {
        role: Role::Viewer,
        scope: Scope::Network,
    }];
    assert!(rbac::authorize(&viewer, Permission::PanelRead, &TargetScope::Network).is_ok());
    assert!(
        rbac::authorize(
            &viewer,
            Permission::PanelModerationBan,
            &TargetScope::Server {
                server_id: "smp-main".into(),
                node_id: Some("pc-fixe".into())
            }
        )
        .is_err()
    );
    // Helper reads player data, denied moderation.
    let helper = [Grant {
        role: Role::Helper,
        scope: Scope::Server {
            server_id: "smp-main".into(),
        },
    }];
    assert!(
        rbac::authorize(
            &helper,
            Permission::PanelInvseeRead,
            &TargetScope::Server {
                server_id: "smp-main".into(),
                node_id: Some("pc-fixe".into())
            }
        )
        .is_ok()
    );
    assert!(
        rbac::authorize(
            &helper,
            Permission::PanelModerationKick,
            &TargetScope::Server {
                server_id: "smp-main".into(),
                node_id: Some("pc-fixe".into())
            }
        )
        .is_err()
    );
    // Moderator moderation at server scope only; cross-scope denied.
    let moderator = [Grant {
        role: Role::Moderator,
        scope: Scope::Server {
            server_id: "smp-main".into(),
        },
    }];
    assert!(
        rbac::authorize(
            &moderator,
            Permission::PanelModerationBan,
            &TargetScope::Server {
                server_id: "smp-main".into(),
                node_id: Some("pc-fixe".into())
            }
        )
        .is_ok()
    );
    assert!(
        rbac::authorize(
            &moderator,
            Permission::PanelModerationBan,
            &TargetScope::Server {
                server_id: "events".into(),
                node_id: Some("node-eu-1".into())
            }
        )
        .is_err()
    );
    assert!(
        rbac::authorize(
            &moderator,
            Permission::PanelLifecycleExecute,
            &TargetScope::Server {
                server_id: "smp-main".into(),
                node_id: Some("pc-fixe".into())
            }
        )
        .is_err()
    );
    // Node grant covers its servers only.
    let node_admin = [Grant {
        role: Role::Admin,
        scope: Scope::Node {
            node_id: "pc-fixe".into(),
        },
    }];
    assert!(
        rbac::authorize(
            &node_admin,
            Permission::PanelLifecycleExecute,
            &TargetScope::Server {
                server_id: "smp-main".into(),
                node_id: Some("pc-fixe".into())
            }
        )
        .is_ok()
    );
    assert!(
        rbac::authorize(
            &node_admin,
            Permission::PanelLifecycleExecute,
            &TargetScope::Server {
                server_id: "events".into(),
                node_id: Some("node-eu-1".into())
            }
        )
        .is_err()
    );
    // Critical node requires exact scope for Admin: Network/Node grants are insufficient.
    let network_admin = [Grant {
        role: Role::Admin,
        scope: Scope::Network,
    }];
    for perm in [
        Permission::PanelIpUnmask,
        Permission::PanelFilesWrite,
        Permission::PanelFilesDelete,
        Permission::PanelConfigEdit,
        Permission::PanelPermsEdit,
        Permission::PanelRollbackExecute,
    ] {
        assert!(
            rbac::authorize(
                &network_admin,
                perm,
                &TargetScope::Server {
                    server_id: "smp-main".into(),
                    node_id: Some("pc-fixe".into())
                }
            )
            .is_err(),
            "critical {perm:?} must deny broad admin scope"
        );
        assert!(
            rbac::authorize(
                &[Grant {
                    role: Role::Admin,
                    scope: Scope::Server {
                        server_id: "smp-main".into()
                    }
                }],
                perm,
                &TargetScope::Server {
                    server_id: "smp-main".into(),
                    node_id: Some("pc-fixe".into())
                }
            )
            .is_ok()
        );
    }
    let owner = [Grant {
        role: Role::Owner,
        scope: Scope::Network,
    }];
    assert!(
        rbac::authorize(
            &owner,
            Permission::PanelRollbackExecute,
            &TargetScope::Server {
                server_id: "smp-main".into(),
                node_id: Some("pc-fixe".into())
            }
        )
        .is_ok()
    );
    assert!(rbac::authorize(&owner, Permission::PanelPolicyManage, &TargetScope::Network).is_ok());
    // Proxy scope isolation.
    let proxy_grant = [Grant {
        role: Role::Admin,
        scope: Scope::Proxy {
            proxy_id: "velocity-1".into(),
        },
    }];
    assert!(
        rbac::authorize(
            &proxy_grant,
            Permission::PanelProxyManage,
            &TargetScope::Proxy {
                proxy_id: "velocity-1".into()
            }
        )
        .is_ok()
    );
    assert!(
        rbac::authorize(
            &proxy_grant,
            Permission::PanelProxyManage,
            &TargetScope::Proxy {
                proxy_id: "velocity-2".into()
            }
        )
        .is_err()
    );
    // Unknown permission string denied.
    assert!(Permission::parse("panel.unknown").is_none());
    let _ = grants;
}

#[test]
fn e1b_plugin_permissions_ignored_and_danger_floor_enforced() {
    let viewer = [Grant {
        role: Role::Viewer,
        scope: Scope::Network,
    }];
    let target = TargetScope::Server {
        server_id: "smp-main".into(),
        node_id: Some("pc-fixe".into()),
    };
    let spoof = PluginActionClaim {
        declared_danger: Some(DangerLevel::Low),
        requested_permissions: vec!["panel.read".into()],
    };
    // Closed ActionKind policy requires moderation.ban, ignoring plugin claim.
    let denied = rbac::authorize_action(
        &viewer,
        ActionKind::ModerationBan,
        &target,
        Some(&spoof),
        None,
    );
    assert!(denied.is_err());
    // Floor cannot be lowered by plugin danger.
    let effective =
        effective_action_policy(ActionKind::ModerationBan, Some(DangerLevel::Low), None);
    assert_eq!(effective.danger, DangerLevel::High);
    assert!(effective.requires_reason);
    assert!(effective.requires_step_up);
    assert_eq!(effective.permission, Permission::PanelModerationBan);
    let lifecycle = effective_action_policy(
        ActionKind::ServerLifecycle,
        Some(DangerLevel::Low),
        Some(DangerLevel::Destructive),
    );
    assert_eq!(lifecycle.danger, DangerLevel::Destructive);
    assert!(lifecycle.requires_step_up);
    // Plugin danger may raise the floor, never lower it.
    let raised = effective_action_policy(
        ActionKind::BackupCreate,
        Some(DangerLevel::Destructive),
        None,
    );
    assert_eq!(raised.danger, DangerLevel::Destructive);
    assert!(raised.requires_step_up);
}

#[test]
fn e1b_actor_assertion_forged_expired_replayed_rejected() {
    let secret = b"panel-test-signing-key-0123456789";
    let now = 1_800_000_000_000u64;
    let assertion = ActorAssertion::issue(
        secret,
        "token:abcd1234",
        Role::Admin,
        Scope::Network,
        Permission::PanelInvseeEdit,
        ActionKind::InventorySlotEdit,
        "fingerprint",
        Some("pc-fixe"),
        Some("smp-main"),
        107,
        "req-1",
        "idem-key-0000001",
        rbac::PANEL_POLICY_VERSION,
        now,
    );
    let cache = ReplayCache::new();
    let expected = AssertionExpectation {
        actor_id: "token:abcd1234",
        permission: Permission::PanelInvseeEdit,
        action_kind: ActionKind::InventorySlotEdit,
        target_fingerprint: "fingerprint",
        node_id: Some("pc-fixe"),
        server_id: Some("smp-main"),
        expected_revision: 107,
        request_id: "req-1",
        idempotency_key: "idem-key-0000001",
        policy_version: rbac::PANEL_POLICY_VERSION,
    };
    rbac::verify_actor_assertion(secret, &assertion, &expected, now + 100, &cache).unwrap();
    // Replay of same assertion rejected.
    let replay = rbac::verify_actor_assertion(secret, &assertion, &expected, now + 100, &cache);
    assert_eq!(replay, Err(AssertionError::Replayed));
    assert_eq!(replay.unwrap_err().http_status(), 403);

    // Forged signature.
    let mut forged = assertion.clone();
    forged.nonce = "nonce-forged".into();
    let forged_res =
        rbac::verify_actor_assertion(secret, &forged, &expected, now + 50, &ReplayCache::new());
    assert_eq!(forged_res, Err(AssertionError::Forged));
    assert_eq!(forged_res.unwrap_err().http_status(), 401);

    // Expired assertion (> 5s TTL window).
    let mut expired = forged;
    expired.sign(secret);
    let expired_res = rbac::verify_actor_assertion(
        secret,
        &expired,
        &expected,
        now + 5_001,
        &ReplayCache::new(),
    );
    assert_eq!(expired_res, Err(AssertionError::Expired));
    assert_eq!(expired_res.unwrap_err().http_status(), 401);

    // Tampered binding, wrong node/server, stale policy.
    let mut valid = expired;
    let correct_nonce = "nonce-valid".into();
    valid.nonce = correct_nonce;
    valid.sign(secret);
    let mut wrong_node = expected.clone();
    wrong_node.node_id = Some("node-eu-1");
    assert_eq!(
        rbac::verify_actor_assertion(secret, &valid, &wrong_node, now + 50, &ReplayCache::new()),
        Err(AssertionError::WrongBinding)
    );
    let mut wrong_kind = expected.clone();
    wrong_kind.action_kind = ActionKind::ModerationBan;
    assert_eq!(
        rbac::verify_actor_assertion(secret, &valid, &wrong_kind, now + 50, &ReplayCache::new()),
        Err(AssertionError::WrongBinding)
    );
    let mut stale_policy = expected.clone();
    stale_policy.policy_version = rbac::PANEL_POLICY_VERSION + 1;
    assert_eq!(
        rbac::verify_actor_assertion(secret, &valid, &stale_policy, now + 50, &ReplayCache::new()),
        Err(AssertionError::StalePolicy)
    );

    // Wrong secret rejected.
    assert_eq!(
        rbac::verify_actor_assertion(
            b"another-secret",
            &valid,
            &expected,
            now + 50,
            &ReplayCache::new()
        ),
        Err(AssertionError::Forged)
    );
}

#[tokio::test]
async fn e1b_moderator_admin_action_rejected_and_viewer_spoof_rejected() {
    let (_dir, state) = fixture_state("rbac-http");
    let app = router(state.clone());
    let moderator = bearer_token(&state, "moderator", "network", "");
    let viewer = bearer_token(&state, "viewer", "network", "");

    // Moderator attempting admin lifecycle action -> 403.
    let lifecycle = json!({
        "schema_version": 1,
        "panel_id": "lifecycle.panel",
        "action_id": "start",
        "kind": "server_lifecycle",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 1,
        "idempotency_key": "idem-mod-lifecycle-001",
        "reason": "Restart requested by on-call",
        "input": {"kind": "server_lifecycle", "server_id": "smp-main", "op": "start", "countdown_secs": 0}
    });
    let (status, body) = send_action(
        &app,
        "lifecycle.panel/actions/start",
        &lifecycle,
        Some(&moderator),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body={body}");

    // Viewer with spoofed plugin panel permission attempting ban action -> 403.
    let ban = mod_request(
        "ban",
        "moderation_ban",
        "smp-main",
        1,
        "idem-viewer-ban-0001",
        Some("Griefing spawn"),
    );
    let (status, body) = send_action(
        &app,
        "moderation.panel/actions/moderate",
        &ban,
        Some(&viewer),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body={body}");

    // Revoked token immediately rejected.
    let (token, prefix) = state
        .store
        .issue_scoped_token("revoked", "admin", "network", "", 3600)
        .unwrap();
    assert!(state.store.revoke_scoped_token(&prefix));
    let (status, _, _) = {
        let mut req = Request::builder()
            .method("GET")
            .uri("/api/v1/flight")
            .header("host", "127.0.0.1")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
        send(&app, req).await
    };
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn e1b_inventory_stale_revision_slot_mismatch_and_idempotency() {
    let (_dir, state) = fixture_state("inv");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");
    let container = player_inventory();

    let initial_rev = state
        .mutations
        .lock()
        .unwrap()
        .container_revision("smp-main", &container)
        .unwrap();
    assert_eq!(initial_rev, 107);

    // Stale expected_revision -> 409 stale_revision with current_revision, no mutation.
    let stale_req = inventory_request(106, "idem-inventory-stale-01", true);
    let (status, body) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &stale_req,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");
    assert_eq!(body["code"], "stale_revision");
    assert_eq!(body["current_revision"], 107);
    assert_eq!(
        state
            .mutations
            .lock()
            .unwrap()
            .container_revision("smp-main", &container),
        Some(107)
    );

    // Slot expectation mismatch -> 409 slot_mismatch, whole batch untouched.
    let mismatch = inventory_request(107, "idem-inventory-mismatch-1", false);
    let (status, body) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &mismatch,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");
    assert_eq!(body["code"], "slot_mismatch");
    assert_eq!(
        state
            .mutations
            .lock()
            .unwrap()
            .container_revision("smp-main", &container),
        Some(107)
    );

    // Valid edit starting from revision 107 requires step-up (destructive/inv-edit) and reason.
    let req_value = inventory_request(107, "idem-inventory-valid-01", true);
    let (status, body) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &req_value,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body={body}");
    assert_eq!(body["code"], "step_up_required");

    let req: ActionRequest = serde_json::from_value(req_value.clone()).unwrap();
    let fingerprint = sunrise_panel::mutations::request_step_up_fingerprint(&req);
    let step_token = state
        .store
        .issue_step_up_ticket(
            "",
            &format!("token:{}", token_prefix(&admin)),
            "inventory_slot_edit",
            &fingerprint,
            Some(107),
            180,
        )
        .unwrap();
    let mut with_step = req_value;
    with_step["step_up_token"] = json!(step_token);
    let (status, body) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &with_step,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["outcome"], "applied");
    assert_eq!(body["new_revision"], 108);
    assert!(
        state
            .mutations
            .lock()
            .unwrap()
            .container_slots("smp-main", &container)
            .unwrap()[0]
            .as_ref()
            .unwrap()
            .item_id
            == "minecraft:diamond"
    );
    let audit_count_after_first = state.store.audit_count();

    // Duplicate Idempotency-Key replays cached result without re-executing.
    let (status, body) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &with_step,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["outcome"], "already_applied");
    assert_eq!(body["new_revision"], 108);
    assert_eq!(state.store.audit_count(), audit_count_after_first);
    assert_eq!(
        state
            .mutations
            .lock()
            .unwrap()
            .container_revision("smp-main", &container),
        Some(108)
    );

    // Same key with different request body -> 409 idempotency_conflict.
    let mut different = with_step.clone();
    different["reason"] = json!("A different reason body for same key");
    let (status, body) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &different,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");
    assert_eq!(body["code"], "idempotency_conflict");

    // 17-edit batch rejected (cap) and NBT > 8192 rejected.
    let edits: Vec<Value> = (0..17)
        .map(|i| json!({"index": i, "expected": {"kind": "empty"}, "new_item": null}))
        .collect();
    let mut too_many = with_step.clone();
    too_many["idempotency_key"] = json!("idem-inventory-17-edits");
    too_many["expected_revision"] = json!(108);
    too_many["input"]["edits"] = json!(edits);
    let (status, _) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &too_many,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let big_nbt = json!({
        "schema_version": 1,
        "panel_id": "invsee.player",
        "action_id": "edit_slots",
        "kind": "inventory_slot_edit",
        "target": {
            "kind": "container",
            "server_id": "smp-main",
            "container": {"kind": "modded_custom", "container_id": "backpack:42", "capacity": 256}
        },
        "expected_revision": 107,
        "idempotency_key": "idem-inventory-big-nbt",
        "reason": "try oversized nbt",
        "input": {
            "kind": "inventory_slot_edit",
            "container": {"kind": "modded_custom", "container_id": "backpack:42", "capacity": 256},
            "edits": [{
                "index": 0,
                "expected": {"kind": "empty"},
                "new_item": {"item_id": "minecraft:stone", "count": 1, "nbt_snbt": "x".repeat(8193)}
            }]
        }
    });
    let big_req: ActionRequest = serde_json::from_value(big_nbt.clone()).unwrap();
    let fp = sunrise_panel::mutations::request_step_up_fingerprint(&big_req);
    let st = state
        .store
        .issue_step_up_ticket(
            "",
            &format!("token:{}", token_prefix(&admin)),
            "inventory_slot_edit",
            &fp,
            Some(107),
            180,
        )
        .unwrap();
    let mut big_nbt = big_nbt;
    big_nbt["step_up_token"] = json!(st);
    let (status, body) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &big_nbt,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
}

fn token_prefix(token: &str) -> &str {
    let mut parts = token.split('_');
    parts.next();
    parts.next();
    parts.next().unwrap_or("")
}

#[tokio::test]
async fn e1b_missing_reason_and_stepup_enforcement() {
    let (_dir, state) = fixture_state("reason");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");

    // Missing reason on destructive lifecycle kill -> 400 reason_required.
    let mut kill = json!({
        "schema_version": 1,
        "panel_id": "lifecycle.panel",
        "action_id": "kill",
        "kind": "server_lifecycle",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 1,
        "idempotency_key": "idem-kill-no-reason-01",
        "input": {"kind": "server_lifecycle", "server_id": "smp-main", "op": "kill", "countdown_secs": 0}
    });
    let (status, body) =
        send_action(&app, "lifecycle.panel/actions/kill", &kill, Some(&admin)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    assert_eq!(body["code"], "reason_required");

    kill["reason"] = json!("Emergency kill due to deadlock");
    let (status, body) =
        send_action(&app, "lifecycle.panel/actions/kill", &kill, Some(&admin)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body={body}");
    assert_eq!(body["code"], "step_up_required");

    // Valid step-up ticket completes and is single-use.
    let req: ActionRequest = serde_json::from_value(kill.clone()).unwrap();
    let fp = sunrise_panel::mutations::request_step_up_fingerprint(&req);
    let st = state
        .store
        .issue_step_up_ticket(
            "",
            &format!("token:{}", token_prefix(&admin)),
            "server_lifecycle",
            &fp,
            Some(1),
            180,
        )
        .unwrap();
    kill["step_up_token"] = json!(st);
    let (status, body) =
        send_action(&app, "lifecycle.panel/actions/kill", &kill, Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["new_revision"], 2);

    // Reusing the consumed ticket with a fresh idempotency key and revision is rejected.
    let mut reuse = kill.clone();
    reuse["idempotency_key"] = json!("idem-kill-reuse-ticket-2");
    reuse["expected_revision"] = json!(2);
    let (status, body) =
        send_action(&app, "lifecycle.panel/actions/kill", &reuse, Some(&admin)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body={body}");
    assert_eq!(body["code"], "step_up_required");

    // Reason with control character rejected.
    let mut bad_reason = mod_request(
        "kick",
        "moderation_kick",
        "smp-main",
        1,
        "idem-kick-bad-reason-1",
        Some("bad\u{0007}reason"),
    );
    let (status, body) = send_action(
        &app,
        "moderation.panel/actions/moderate",
        &bad_reason,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    assert_eq!(body["code"], "reason_required");
    bad_reason["reason"] = json!("Kick for spamming chat");
    let _ = send_action(
        &app,
        "moderation.panel/actions/moderate",
        &bad_reason,
        Some(&admin),
    )
    .await;
}

#[tokio::test]
async fn e1b_csrf_origin_and_session_cookie_flow() {
    let (_dir, state) = fixture_state("csrf");
    let app = router(state.clone());
    let session = state
        .store
        .create_session("user:owner", "moderator", "network", "", 3600)
        .unwrap();
    let cookie = format!("sunrise_session={}", session.session_id);
    let body = json!({
        "schema_version": 1,
        "panel_id": "announcements.panel",
        "action_id": "send",
        "kind": "announcement_send",
        "target": {"kind": "panel"},
        "expected_revision": 1,
        "idempotency_key": "idem-announce-csrf-001",
        "reason": "Scheduled maintenance notice",
        "input": {"kind": "announcement_send", "scope": {"kind": "network"}, "message": "Restart in 10 minutes"}
    });
    let uri = "/api/v1/panels/announcements.panel/actions/send";

    // Missing CSRF token -> 403 csrf_failed.
    let (status, _, text) = send(
        &app,
        post_request(uri, &body, None, Some(&cookie), None, Some(ORIGIN_OK)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("csrf_failed"), "{text}");

    // Wrong CSRF token -> 403.
    let (status, _, text) = send(
        &app,
        post_request(
            uri,
            &body,
            None,
            Some(&cookie),
            Some("wrong"),
            Some(ORIGIN_OK),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("csrf_failed"));

    // Missing Origin -> 403 origin_rejected.
    let (status, _, text) = send(
        &app,
        post_request(
            uri,
            &body,
            None,
            Some(&cookie),
            Some(&session.csrf_token),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("origin_rejected"), "{text}");

    // Foreign Origin -> 403.
    let (status, _, text) = send(
        &app,
        post_request(
            uri,
            &body,
            None,
            Some(&cookie),
            Some(&session.csrf_token),
            Some("https://evil.example"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("origin_rejected"));

    // Sec-Fetch-Site cross-site -> 403.
    let mut req = post_request(
        uri,
        &body,
        None,
        Some(&cookie),
        Some(&session.csrf_token),
        Some(ORIGIN_OK),
    );
    req.headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().unwrap());
    let (status, _, text) = send(&app, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("origin_rejected"), "{text}");

    // CSRF token in query parameter rejected.
    let (status, _, text) = send(
        &app,
        post_request(
            &format!("{uri}?csrf={}", session.csrf_token),
            &body,
            None,
            Some(&cookie),
            Some(&session.csrf_token),
            Some(ORIGIN_OK),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(text.contains("csrf_failed"), "{text}");

    // Tampered/missing session cookie rejected 401.
    let (status, _, _) = send(
        &app,
        post_request(
            uri,
            &body,
            None,
            Some("sunrise_session=not-a-session"),
            Some(&session.csrf_token),
            Some(ORIGIN_OK),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Same-origin + valid CSRF succeeds.
    let (status, _, text) = send(
        &app,
        post_request(
            uri,
            &body,
            None,
            Some(&cookie),
            Some(&session.csrf_token),
            Some(ORIGIN_OK),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"ok\":true"));

    // Bearer action with foreign Origin rejected, no Origin allowed.
    let admin = bearer_token(&state, "admin", "network", "");
    let mut body2 = body.clone();
    body2["idempotency_key"] = json!("idem-announce-bearer-01");
    body2["expected_revision"] = json!(2);
    let (status, _, text) = send(
        &app,
        post_request(
            uri,
            &body2,
            Some(&admin),
            None,
            None,
            Some("https://evil.example"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert!(text.contains("origin_rejected"));
    let (status, _, text) = send(
        &app,
        post_request(uri, &body2, Some(&admin), None, None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
}

#[tokio::test]
async fn e1b_lifecycle_broadcast_cron_backup_announcement_moderation_audit() {
    let (_dir, state) = fixture_state("ops");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");

    // Server lifecycle graceful_stop with countdown broadcast, step-up required.
    let graceful = json!({
        "schema_version": 1,
        "panel_id": "lifecycle.panel",
        "action_id": "graceful_stop",
        "kind": "server_lifecycle",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 1,
        "idempotency_key": "idem-lifecycle-graceful-1",
        "reason": "Graceful stop for maintenance window",
        "input": {"kind": "server_lifecycle", "server_id": "smp-main", "op": "graceful_stop", "countdown_secs": 30}
    });
    let (status, body) = send_action(
        &app,
        "lifecycle.panel/actions/graceful_stop",
        &graceful,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body={body}");
    let req: ActionRequest = serde_json::from_value(graceful.clone()).unwrap();
    let fp = sunrise_panel::mutations::request_step_up_fingerprint(&req);
    let st = state
        .store
        .issue_step_up_ticket(
            "",
            &format!("token:{}", token_prefix(&admin)),
            "server_lifecycle",
            &fp,
            Some(1),
            180,
        )
        .unwrap();
    let mut graceful = graceful;
    graceful["step_up_token"] = json!(st);
    let (status, body) = send_action(
        &app,
        "lifecycle.panel/actions/graceful_stop",
        &graceful,
        Some(&admin),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    {
        let engine = state.mutations.lock().unwrap();
        let b = engine.broadcasts();
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].server_id, "smp-main");
        assert_eq!(b[0].countdown_secs, 30);
        assert!(b[0].message.contains("gracefully"));
        assert_eq!(
            engine.lifecycle_state("smp-main").unwrap().status,
            "stopping"
        );
    }

    // Cron upsert validates schedule and rejects arbitrary shell-like schedules.
    let bad_cron = json!({
        "schema_version": 1,
        "panel_id": "cron.panel",
        "action_id": "upsert",
        "kind": "cron_upsert",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 1,
        "idempotency_key": "idem-cron-bad-schedule",
        "reason": "Attempt arbitrary command",
        "input": {"kind": "cron_upsert", "job_id": null, "name": "bad", "schedule": "rm -rf /", "action": "backup_create", "enabled": true}
    });
    let (status, body) =
        send_action(&app, "cron.panel/actions/upsert", &bad_cron, Some(&admin)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    assert_eq!(body["code"], "invalid_input");

    let cron = json!({
        "schema_version": 1,
        "panel_id": "cron.panel",
        "action_id": "upsert",
        "kind": "cron_upsert",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 1,
        "idempotency_key": "idem-cron-upsert-0001",
        "reason": "Nightly backup schedule",
        "input": {"kind": "cron_upsert", "job_id": "nightly", "name": "Nightly backup", "schedule": "@every 1h", "action": "backup_create", "enabled": true}
    });
    let (status, body) = send_action(&app, "cron.panel/actions/upsert", &cron, Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["new_revision"], 2);
    let job_id = body["result"]["job"]["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(job_id, "nightly");

    // CronRunNow triggers a manual backup.
    let run_now = json!({
        "schema_version": 1,
        "panel_id": "cron.panel",
        "action_id": "run_now",
        "kind": "cron_run_now",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 2,
        "idempotency_key": "idem-cron-run-now-001",
        "reason": "Manual backup trigger before deploy",
        "input": {"kind": "cron_run_now", "job_id": "nightly"}
    });
    let (status, body) =
        send_action(&app, "cron.panel/actions/run_now", &run_now, Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let backup_id = body["result"]["triggered_backup_id"]
        .as_str()
        .unwrap()
        .to_string();

    // BackupCreate via action produces manifest SHA-256; restore requires step-up + matching confirm.
    let create = json!({
        "schema_version": 1,
        "panel_id": "backup.panel",
        "action_id": "create",
        "kind": "backup_create",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 1,
        "idempotency_key": "idem-backup-create-001",
        "input": {"kind": "backup_create", "server_id": "smp-main", "label": "pre-deploy"}
    });
    let (status, body) =
        send_action(&app, "backup.panel/actions/create", &create, Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["new_revision"], 2);
    let create_backup_id = body["result"]["backup_id"].as_str().unwrap().to_string();
    let manifest = body["result"]["manifest_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(manifest.len(), 64);

    let restore = json!({
        "schema_version": 1,
        "panel_id": "backup.panel",
        "action_id": "restore",
        "kind": "backup_restore",
        "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 2,
        "idempotency_key": "idem-backup-restore-01",
        "reason": "Restore pre-deploy backup after failed deploy",
        "input": {"kind": "backup_restore", "server_id": "smp-main", "backup_id": create_backup_id, "confirm_sha256": manifest}
    });
    // E1c: unpreviewed backup restore is rejected before step-up.
    let (status, body) =
        send_action(&app, "backup.panel/actions/restore", &restore, Some(&admin)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body={body}");
    assert_eq!(body["code"], "invalid_input");
    // Create a two-phase preview token bound to this backup restore plan.
    let preview_req = json!({
        "kind": "backup_restore",
        "server_id": "smp-main",
        "backup_id": create_backup_id
    });
    let (status, _, text) = send(
        &app,
        post_request(
            "/api/v1/previews",
            &preview_req,
            Some(&admin),
            None,
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let preview: Value = serde_json::from_str(&text).unwrap();
    let preview_id = preview["preview"]["preview_id"]
        .as_str()
        .unwrap()
        .to_string();
    let preview_sha = preview["preview"]["preview_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(preview["preview"]["affected_count"], 1);
    assert!(preview["preview"]["expires_at_ms"].as_u64().unwrap() > 0);
    let mut restore = restore;
    restore["input"]["preview_id"] = json!(preview_id);
    restore["input"]["preview_sha256"] = json!(preview_sha);
    let (status, body) =
        send_action(&app, "backup.panel/actions/restore", &restore, Some(&admin)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body={body}");
    let req: ActionRequest = serde_json::from_value(restore.clone()).unwrap();
    let fp = sunrise_panel::mutations::request_step_up_fingerprint(&req);
    let st = state
        .store
        .issue_step_up_ticket(
            "",
            &format!("token:{}", token_prefix(&admin)),
            "backup_restore",
            &fp,
            Some(2),
            180,
        )
        .unwrap();
    restore["step_up_token"] = json!(st);
    let (status, body) =
        send_action(&app, "backup.panel/actions/restore", &restore, Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["new_revision"], 3);
    assert!(
        state
            .mutations
            .lock()
            .unwrap()
            .backups()
            .any(|b| b.backup_id == backup_id)
    );

    // Moderation warn/mute/kick/tempban/ban/unban flow.
    let mut expected = 1u64;
    let ops = [
        ("warn", "moderation_warn", None, false),
        ("mute", "moderation_mute", Some(600u32), false),
        ("kick", "moderation_kick", None, true),
        ("tempban", "moderation_tempban", Some(3600), true),
        ("ban", "moderation_ban", None, true),
        ("unban", "moderation_unban", None, false),
    ];
    for (op, kind, duration, needs_stepup) in ops {
        let idem = format!("idem-mod-{op}-000001");
        let mut req_value = mod_request(
            op,
            kind,
            "smp-main",
            expected,
            &idem,
            Some("Moderation reason for player"),
        );
        if let Some(d) = duration {
            req_value["input"]["duration_secs"] = json!(d);
        }
        if needs_stepup {
            let req: ActionRequest = serde_json::from_value(req_value.clone()).unwrap();
            let fp = sunrise_panel::mutations::request_step_up_fingerprint(&req);
            let st = state
                .store
                .issue_step_up_ticket(
                    "",
                    &format!("token:{}", token_prefix(&admin)),
                    kind,
                    &fp,
                    Some(expected),
                    180,
                )
                .unwrap();
            req_value["step_up_token"] = json!(st);
        }
        let (status, body) = send_action(
            &app,
            "moderation.panel/actions/moderate",
            &req_value,
            Some(&admin),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "op={op} body={body}");
        expected += 1;
        assert_eq!(body["new_revision"], expected);
    }
    assert_eq!(state.mutations.lock().unwrap().punishments().len(), 6);

    // Announcement network broadcast.
    let ann = json!({
        "schema_version": 1,
        "panel_id": "announcements.panel",
        "action_id": "send",
        "kind": "announcement_send",
        "target": {"kind": "panel"},
        "expected_revision": 1,
        "idempotency_key": "idem-announce-network-1",
        "reason": "Maintenance notice",
        "input": {"kind": "announcement_send", "scope": {"kind": "network"}, "message": "Network restart soon"}
    });
    let (status, body) =
        send_action(&app, "announcements.panel/actions/send", &ann, Some(&admin)).await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    assert_eq!(body["result"]["rendered_message"], "Network restart soon");

    // Audit entries are complete and hash chain verifies.
    let events = state.store.list_audit(200, None);
    assert!(events.len() >= 10);
    let moderation_audit = events
        .iter()
        .find(|e| e.action_kind == "moderation_kick")
        .expect("kick audit");
    let payload: Value = serde_json::from_str(&moderation_audit.payload).unwrap();
    assert_eq!(payload["role"], "admin");
    assert_eq!(payload["action_kind"], "moderation_kick");
    assert!(payload["reason"].as_str().unwrap().contains("Moderation"));
    assert!(payload["before"].is_string());
    assert!(payload["after"].is_string());
    assert_eq!(payload["result"], "applied");
    assert_eq!(payload["step_up"]["used"], true);
    assert!(payload["new_revision"].as_u64().is_some());
    assert_eq!(
        state.store.verify_audit_chain().unwrap(),
        state.store.audit_count()
    );
}

#[tokio::test]
async fn e1b_audit_failure_fails_closed_before_execution() {
    let (_dir, state) = fixture_state("auditfail");
    let app = router(state.clone());
    let admin = bearer_token(&state, "admin", "network", "");
    let container = player_inventory();
    let req_value = inventory_request(107, "idem-inventory-audit-fail", true);
    let req: ActionRequest = serde_json::from_value(req_value.clone()).unwrap();
    let fp = sunrise_panel::mutations::request_step_up_fingerprint(&req);
    let st = state
        .store
        .issue_step_up_ticket(
            "",
            &format!("token:{}", token_prefix(&admin)),
            "inventory_slot_edit",
            &fp,
            Some(107),
            180,
        )
        .unwrap();
    let mut req_value = req_value;
    req_value["step_up_token"] = json!(st);
    state.store.set_fail_audits(true);
    let (status, body) = send_action(
        &app,
        "invsee.player/actions/edit_slots",
        &req_value,
        Some(&admin),
    )
    .await;
    state.store.set_fail_audits(false);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "body={body}");
    assert_eq!(body["code"], "audit_unavailable");
    assert_eq!(
        state
            .mutations
            .lock()
            .unwrap()
            .container_revision("smp-main", &container),
        Some(107)
    );
}

#[test]
fn e1b_action_input_closed_enum_and_schedule_validation() {
    // Closed ActionKind / ActionInput binding.
    let input = ActionInput::ServerLifecycle {
        server_id: "smp-main".into(),
        op: LifecycleOp::GracefulStop,
        countdown_secs: 10,
    };
    assert_eq!(input.kind(), ActionKind::ServerLifecycle);
    let m = ActionInput::Moderation {
        player_id: PLAYER_ID.into(),
        op: ModerationOp::Tempban,
        duration_secs: Some(60),
    };
    assert_eq!(m.kind(), ActionKind::ModerationTempban);
    let a = ActionInput::AnnouncementSend {
        scope: AnnouncementScope::Network,
        message: "hi".into(),
    };
    assert_eq!(a.kind(), ActionKind::AnnouncementSend);
    let c = ActionInput::CronUpsert {
        job_id: None,
        name: "n".into(),
        schedule: "@every 5m".into(),
        action: CronActionKind::BackupCreate,
        enabled: true,
    };
    assert_eq!(c.kind(), ActionKind::CronUpsert);
    // Unknown action kind / unknown field is rejected at deserialization.
    let unknown_kind = json!({
        "schema_version": 1, "panel_id": "p", "action_id": "a",
        "kind": "plugin_custom_exec", "target": {"kind": "panel"},
        "expected_revision": 1, "idempotency_key": "0123456789abcdef",
        "input": {"kind": "plugin_custom_exec"}
    });
    assert!(serde_json::from_value::<ActionRequest>(unknown_kind).is_err());
    let unknown_field = json!({
        "schema_version": 1, "panel_id": "p", "action_id": "a",
        "kind": "server_lifecycle", "target": {"kind": "server", "server_id": "smp-main"},
        "expected_revision": 1, "idempotency_key": "0123456789abcdef",
        "input": {"kind": "server_lifecycle", "server_id": "smp-main", "op": "start", "countdown_secs": 0, "shell": "rm -rf /"}
    });
    assert!(serde_json::from_value::<ActionRequest>(unknown_field).is_err());
    // Slot types round-trip.
    let edit = SlotEdit {
        index: 0,
        expected: SlotExpectation::Empty,
        new_item: Some(NewItemStack {
            item_id: "minecraft:stone".into(),
            count: 1,
            nbt_snbt: None,
        }),
    };
    let _ = serde_json::to_value(edit).unwrap();
    let _ = serde_json::to_value(ContainerRef::ModdedCustom {
        container_id: "backpack:42".into(),
        capacity: 256,
    })
    .unwrap();
    let _ = wire::PANEL_WIRE_VERSION;
    let _ = AnnouncementScope::Server {
        server_id: "smp-main".into(),
    };
    let _ = NewItemStack {
        item_id: "minecraft:stone".into(),
        count: 1,
        nbt_snbt: None,
    };
}
