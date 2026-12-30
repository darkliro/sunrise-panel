mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::AUTHORIZATION;
use axum::http::{Request, StatusCode};
use common::{fixture_state, router, send};
use serde_json::{Value, json};
use sunrise_panel::catalog::{
    self, CatalogClient, CatalogSource, MAX_ICON_BYTES, OfficialCatalog, validate_icon_bytes,
    validate_icon_rel_path,
};
use sunrise_panel::setup_wizard::{SetupOptions, SetupWizard, merge_official_catalog};
use sunrise_panel::state::AppState;
use tower::ServiceExt;

fn sha(ch: char) -> String {
    ch.to_string().repeat(64)
}

fn fixture_json() -> String {
    json!({
        "schema": 2,
        "serial": 7,
        "generated": "2026-12-28T00:00:00Z",
        "builds": [
            {"id": "nightly-2026-11-20-9425651", "commit": "9425651"},
            {"id": "dev-2026-12-02-814d486", "commit": "814d486"}
        ],
        "categories": [
            {"id": "social", "icon": "users", "kinds": ["native-mod"]},
            {"id": "utility", "icon": "wrench", "kinds": ["mod", "native-mod"]}
        ],
        "projects": [
            {
                "id": "0NGqlII7",
                "slug": "villagefolk",
                "mod": "villagefolk",
                "kind": "native-mod",
                "name": "Villagefolk",
                "summary": "Give every villager a name to remember.",
                "authors": ["EAnathos"],
                "license": "PolyForm-Noncommercial-1.0.0",
                "icon": "pages/0NGqlII7/icon.png",
                "categories": ["social", "utility"],
                "downloads": 1093,
                "releases": [
                    {
                        "version": "1.0.0",
                        "published": "2026-11-26",
                        "sunrise": "nightly-2026-11-20-9425651",
                        "fits": [],
                        "does_not_fit": ["nightly-2026-11-20-9425651"],
                        "file": {
                            "url": "https://github.com/EAnathos/sunrise-villagefolk/releases/download/v1.0.0/villagefolk-1.0.0.smod",
                            "size": 1582644,
                            "sha256": sha('a')
                        }
                    },
                    {
                        "version": "1.0.1",
                        "published": "2026-11-26",
                        "sunrise": "nightly-2026-11-20-9425651",
                        "fits": ["nightly-2026-11-20-9425651"],
                        "does_not_fit": [],
                        "file": {
                            "url": "https://github.com/EAnathos/sunrise-villagefolk/releases/download/v1.0.1/villagefolk-1.0.1.smod",
                            "size": 19348,
                            "sha256": sha('b')
                        }
                    }
                ]
            },
            {
                "id": "BBBB2222",
                "slug": "partial-mod",
                "mod": "partialmod",
                "kind": "mod",
                "name": "Partial Mod",
                "summary": "Has one revoked release and one good release.",
                "icon": "pages/BBBB2222/icon.png",
                "categories": ["social"],
                "downloads": 42,
                "releases": [
                    {
                        "version": "0.9.0",
                        "published": "2026-11-20",
                        "sunrise": "dev-2026-12-02-814d486",
                        "fits": ["dev-2026-12-02-814d486"],
                        "does_not_fit": [],
                        "file": {
                            "url": "https://github.com/example/partial/releases/download/v0.9.0/partial-0.9.0.smod",
                            "size": 2048,
                            "sha256": sha('d')
                        }
                    },
                    {
                        "version": "1.0.1",
                        "published": "2026-11-26",
                        "sunrise": "dev-2026-12-02-814d486",
                        "fits": ["dev-2026-12-02-814d486"],
                        "does_not_fit": [],
                        "file": {
                            "url": "https://github.com/example/partial/releases/download/v1.0.1/partial-1.0.1.smod",
                            "size": 4096,
                            "sha256": sha('e')
                        }
                    }
                ]
            },
            {
                "id": "BADICON1",
                "slug": "bad-icon",
                "mod": "badicon",
                "kind": "native-mod",
                "name": "Bad Icon Mod",
                "summary": "Project whose icon path tries to escape pages/.",
                "icon": "../secret.png",
                "categories": ["utility"],
                "downloads": 1,
                "releases": [
                    {
                        "version": "0.1.0",
                        "published": "2026-11-20",
                        "sunrise": "dev-2026-12-02-814d486",
                        "fits": ["dev-2026-12-02-814d486"],
                        "does_not_fit": [],
                        "file": {
                            "url": "https://github.com/example/bad/releases/download/v0.1.0/bad-0.1.0.smod",
                            "size": 10,
                            "sha256": sha('9')
                        }
                    }
                ]
            },
            {
                "id": "AAAA1111",
                "slug": "revoked-mod",
                "mod": "revokedmod",
                "kind": "native-mod",
                "name": "Revoked Mod",
                "summary": "Entire project is revoked.",
                "icon": "pages/AAAA1111/icon.png",
                "categories": ["utility"],
                "downloads": 9999,
                "releases": [
                    {
                        "version": "1.0.0",
                        "published": "2026-11-20",
                        "sunrise": "dev-2026-12-02-814d486",
                        "fits": ["dev-2026-12-02-814d486"],
                        "does_not_fit": [],
                        "file": {
                            "url": "https://github.com/example/revoked/releases/download/v1.0.0/revoked-1.0.0.smod",
                            "size": 100,
                            "sha256": sha('c')
                        }
                    }
                ]
            }
        ],
        "revoked": [
            {"project": "AAAA1111", "sha256": null, "reason": "takedown", "date": "2026-12-01"},
            {"project": "BBBB2222", "sha256": sha('e'), "reason": "bad release", "date": "2026-12-01"}
        ],
        "collections": []
    })
    .to_string()
}

fn bearer(state: &AppState, role: &str, scope_kind: &str, scope_id: &str) -> String {
    let (token, _) = state
        .store
        .issue_scoped_token("i1", role, scope_kind, scope_id, 3600)
        .unwrap();
    token
}

fn get_req(uri: &str, bearer: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(uri)
        .header("host", "127.0.0.1");
    if let Some(token) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let mut req = builder.body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41234))));
    req
}

async fn get_json(
    app: &axum::Router,
    uri: &str,
    token: &str,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let (status, headers, text) = send(app, get_req(uri, Some(token))).await;
    let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, value, headers)
}

#[test]
fn i1_schema2_parse_and_filters() {
    let catalog = OfficialCatalog::parse_str(&fixture_json()).expect("schema 2 fixture");
    assert_eq!(catalog.schema, 2);
    assert_eq!(catalog.serial, 7);
    assert_eq!(catalog.builds.len(), 2);
    assert_eq!(catalog.categories.len(), 2);
    assert_eq!(catalog.projects.len(), 3);

    let village = catalog
        .projects
        .iter()
        .find(|p| p.id == "0NGqlII7")
        .expect("villagefolk");
    assert_eq!(village.mod_id, "villagefolk");
    assert_eq!(village.releases.len(), 2);
    assert_eq!(village.latest_release().unwrap().version, "1.0.1");
    assert_eq!(village.latest_release().unwrap().sha256, sha('b'));

    let by_query = catalog.filter_projects(Some("VILLAGER"), None, None, None);
    assert_eq!(by_query.len(), 1);
    assert_eq!(by_query[0].id, "0NGqlII7");

    let by_category = catalog.filter_projects(None, Some("social"), None, None);
    assert_eq!(by_category.len(), 2);

    let by_kind = catalog.filter_projects(None, None, Some("mod"), None);
    assert_eq!(by_kind.len(), 1);
    assert_eq!(by_kind[0].id, "BBBB2222");

    let by_build = catalog.filter_projects(None, None, None, Some("nightly-2026-11-20-9425651"));
    assert_eq!(by_build.len(), 1);
    assert_eq!(by_build[0].id, "0NGqlII7");

    let by_build2 = catalog.filter_projects(None, None, None, Some("dev-2026-12-02-814d486"));
    assert_eq!(by_build2.len(), 2);

    let none = catalog.filter_projects(None, None, None, Some("nonexistent-build"));
    assert!(none.is_empty());

    assert!(OfficialCatalog::parse_str(r#"{"schema":1,"projects":[]}"#).is_err());
    assert!(OfficialCatalog::parse_str("not json").is_err());
}

#[test]
fn i1_revoked_projects_and_releases_are_filtered() {
    let catalog = OfficialCatalog::parse_str(&fixture_json()).expect("fixture");
    assert!(catalog.projects.iter().all(|p| p.id != "AAAA1111"));
    assert!(catalog.projects.iter().all(|p| p.name != "Revoked Mod"));
    let partial = catalog
        .projects
        .iter()
        .find(|p| p.id == "BBBB2222")
        .expect("partial");
    assert_eq!(partial.releases.len(), 1);
    assert_eq!(partial.releases[0].version, "0.9.0");
    assert_eq!(partial.releases[0].sha256, sha('d'));

    let client = CatalogClient::offline();
    client.seed_fixture(&fixture_json()).unwrap();
    assert!(client.find_release("villagefolk", &sha('b')).is_ok());
    assert!(client.find_release("0NGqlII7", &sha('b')).is_ok());
    let err = client.find_release("partialmod", &sha('e')).unwrap_err();
    assert_eq!(err.status, 400);
    let err = client.find_release("revokedmod", &sha('c')).unwrap_err();
    assert_eq!(err.status, 400);
    assert!(client.find_release("villagefolk", "zz").is_err());
}

#[test]
fn i1_icon_paths_magic_bytes_and_size_cap() {
    assert_eq!(
        validate_icon_rel_path("pages/0NGqlII7/icon.png").unwrap(),
        "pages/0NGqlII7/icon.png"
    );
    for bad in [
        "",
        "/pages/x/icon.png",
        "pages/../secret.png",
        "pages/0NGqlII7/../../secret.png",
        "other/0NGqlII7/icon.png",
        "pages/%2e%2e/secret.png",
        "pages/0NGqlII7/icon.png?x=1",
        "pages/0NGqlII7\\icon.png",
    ] {
        assert!(
            validate_icon_rel_path(bad).is_err(),
            "icon path should be rejected: {bad}"
        );
    }

    let png = b"\x89PNG\r\n\x1a\nrest";
    let jpeg = b"\xff\xd8\xffrest";
    let webp = b"RIFF\x00\x00\x00\x00WEBPrest";
    assert_eq!(validate_icon_bytes(png).unwrap(), "image/png");
    assert_eq!(validate_icon_bytes(jpeg).unwrap(), "image/jpeg");
    assert_eq!(validate_icon_bytes(webp).unwrap(), "image/webp");
    assert_eq!(catalog::icon_content_type(png), Some("image/png"));
    assert!(validate_icon_bytes(b"<svg onload=alert(1)>").is_err());
    assert!(validate_icon_bytes(b"").is_err());
    let oversized = vec![0u8; MAX_ICON_BYTES as usize + 1];
    assert_eq!(validate_icon_bytes(&oversized).unwrap_err().status, 413);

    let client = CatalogClient::offline();
    client.seed_fixture(&fixture_json()).unwrap();
    let err = client.resolve_icon("BADICON1").unwrap_err();
    assert_eq!(err.status, 400);
    let err = client.resolve_icon("..").unwrap_err();
    assert_eq!(err.status, 400);
    let err = client.resolve_icon("UNKNOWN1").unwrap_err();
    assert_eq!(err.status, 404);
    assert!(client.preload_icon("0NGqlII7", b"nope").is_err());
}

#[tokio::test]
async fn i1_api_catalog_filters_and_rbac_with_seeded_fixture() {
    let (_dir, state) = fixture_state("i1-api");
    state.catalog.seed_fixture(&fixture_json()).unwrap();
    let app = router(state.clone());
    let viewer = bearer(&state, "viewer", "network", "");
    let ghost = bearer(&state, "viewer", "server", "ghost");

    let (status, v, headers) = get_json(&app, "/api/v1/catalog/mods", &viewer).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(v["source"], "live");
    assert_eq!(v["count"], 3);
    let mods = v["mods"].as_array().unwrap();
    assert_eq!(mods.len(), 3);
    assert!(mods.iter().all(|m| m["id"] != "AAAA1111"));
    let village = mods
        .iter()
        .find(|m| m["id"] == "0NGqlII7")
        .expect("village");
    assert_eq!(village["icon_url"], "/api/v1/catalog/icon/0NGqlII7");
    assert_eq!(village["version"], "1.0.1");
    assert_eq!(village["sha256"], sha('b'));
    assert_eq!(village["size"], 19348);
    assert_eq!(village["downloads"], 1093);
    assert_eq!(village["categories"], json!(["social", "utility"]));
    assert_eq!(village["fits"], json!(["nightly-2026-11-20-9425651"]));
    let partial = mods
        .iter()
        .find(|m| m["id"] == "BBBB2222")
        .expect("partial");
    assert_eq!(partial["version"], "0.9.0");
    assert_eq!(partial["sha256"], sha('d'));
    let bad_icon = mods
        .iter()
        .find(|m| m["id"] == "BADICON1")
        .expect("bad icon");
    assert_eq!(bad_icon["has_icon"], false);

    let (status, v, _) = get_json(&app, "/api/v1/catalog/mods?q=village", &viewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["count"], 1);
    assert_eq!(v["mods"][0]["id"], "0NGqlII7");

    let (_, v, _) = get_json(&app, "/api/v1/catalog/mods?category=social", &viewer).await;
    assert_eq!(v["count"], 2);
    let (_, v, _) = get_json(&app, "/api/v1/catalog/mods?kind=mod", &viewer).await;
    assert_eq!(v["count"], 1);
    assert_eq!(v["mods"][0]["id"], "BBBB2222");
    let (_, v, _) = get_json(
        &app,
        "/api/v1/catalog/mods?build=nightly-2026-11-20-9425651",
        &viewer,
    )
    .await;
    assert_eq!(v["count"], 1);
    assert_eq!(v["mods"][0]["id"], "0NGqlII7");
    let (_, v, _) = get_json(
        &app,
        "/api/v1/catalog/mods?build=dev-2026-12-02-814d486",
        &viewer,
    )
    .await;
    assert_eq!(v["count"], 2);

    let (status, v, _) = get_json(&app, "/api/v1/catalog/mods", &ghost).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["code"], "forbidden");

    let (status, _, _) = get_json(&app, "/api/v1/catalog/icon/0NGqlII7", &ghost).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn i1_icon_proxy_headers_and_rejections() {
    let (_dir, state) = fixture_state("i1-icon");
    state.catalog.seed_fixture(&fixture_json()).unwrap();
    let png = b"\x89PNG\r\n\x1a\nfake-icon-bytes";
    state.catalog.preload_icon("0NGqlII7", png).unwrap();
    let app = router(state.clone());
    let viewer = bearer(&state, "viewer", "network", "");
    let ghost = bearer(&state, "viewer", "server", "ghost");

    let (status, headers, body) = send(
        &app,
        get_req("/api/v1/catalog/icon/0NGqlII7", Some(&viewer)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("content-type").unwrap(), "image/png");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(
        headers.get("cache-control").unwrap(),
        "public, max-age=86400"
    );
    assert!(headers.contains_key("content-security-policy"));
    assert!(body.starts_with("\u{fffd}PNG") || !body.is_empty());

    let (status, _, _) = send(
        &app,
        get_req("/api/v1/catalog/icon/UNKNOWN1", Some(&viewer)),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(&app, get_req("/api/v1/catalog/icon/bad..id", Some(&viewer))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = send(
        &app,
        get_req("/api/v1/catalog/icon/AAAA1111", Some(&viewer)),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(&app, get_req("/api/v1/catalog/icon/0NGqlII7", Some(&ghost))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn i1_offline_fallback_to_embedded_43_catalog() {
    let client = CatalogClient::offline();
    let (snapshot, source) = client.snapshot_with_source();
    assert_eq!(source, CatalogSource::Embedded);
    assert_eq!(snapshot.projects.len(), 43);
    assert!(
        snapshot
            .projects
            .iter()
            .any(|p| p.id == "sunrise-coreprotect")
    );
    assert!(snapshot.projects.iter().all(|p| p.releases.len() == 1));

    let (_dir, state) = fixture_state("i1-offline");
    let app = router(state.clone());
    let viewer = bearer(&state, "viewer", "network", "");
    let (status, v, _) = get_json(&app, "/api/v1/catalog/mods", &viewer).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["source"], "embedded");
    assert_eq!(v["count"], 43);
    assert_eq!(v["mods"].as_array().unwrap().len(), 43);

    let admin = bearer(&state, "admin", "server", "smp-main");
    let (status, _, page) = send(&app, get_req("/servers/smp-main/mods", Some(&admin))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Official Sunrise Mods Catalog"));
    assert!(page.contains("embedded 43-plugin fallback"));
    assert!(page.contains("mod-icon-fallback"));
    assert!(page.contains("sunrise-coreprotect"));
}

#[tokio::test]
async fn i1_mods_page_renders_catalog_browser_and_install_action() {
    let (_dir, state) = fixture_state("i1-page");
    state.catalog.seed_fixture(&fixture_json()).unwrap();
    let app = router(state.clone());
    let admin = bearer(&state, "admin", "server", "smp-main");
    let viewer = bearer(&state, "viewer", "server", "smp-main");

    let (status, _, page) = send(&app, get_req("/servers/smp-main/mods", Some(&admin))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Official Sunrise Mods Catalog"));
    assert!(page.contains("name=\"q\""));
    assert!(page.contains("<option value=\"social\""));
    assert!(page.contains("<img class=\"mod-icon\" src=\"/api/v1/catalog/icon/0NGqlII7\""));
    assert!(page.contains("Villagefolk"));
    assert!(page.contains("Give every villager a name to remember."));
    assert!(page.contains("1.0.1"));
    assert!(page.contains("data-kind=\"mod_install_catalog\""));
    assert!(page.contains(&sha('b')));
    assert!(!page.contains("Revoked Mod"));
    assert!(page.contains("Bad Icon Mod"));

    let (status, _, page) = send(
        &app,
        get_req("/servers/smp-main/mods?q=village", Some(&admin)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Villagefolk"));
    assert!(page.contains("name=\"q\" value=\"village\""));
    assert!(!page.contains("Partial Mod"));
    assert!(!page.contains("Bad Icon Mod"));

    // Read-only viewers see the catalog but no install button.
    let (status, _, page) = send(&app, get_req("/servers/smp-main/mods", Some(&viewer))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Official Sunrise Mods Catalog"));
    assert!(!page.contains("data-kind=\"mod_install_catalog\""));
}

#[tokio::test]
async fn i1_setup_wizard_step2_merges_official_catalog_and_icons() {
    let dir = common::TempDir::new("i1-wizard");
    let mut opts = SetupOptions::new(8137, dir.0.join("work"));
    let official = OfficialCatalog::parse_str(&fixture_json()).unwrap();
    merge_official_catalog(&mut opts.catalog, &official);
    let client = CatalogClient::offline();
    client.seed_fixture(&fixture_json()).unwrap();
    client
        .preload_icon("0NGqlII7", b"\x89PNG\r\n\x1a\nicon")
        .unwrap();
    opts.catalog_client = client;
    opts.online_fetch = true;
    let wizard = Arc::new(SetupWizard::with_options(opts));
    assert_eq!(wizard.catalog_plugins().len(), 46);
    let official_plugin = wizard
        .catalog_plugins()
        .into_iter()
        .find(|p| p.id == "0NGqlII7")
        .expect("merged official plugin");
    assert_eq!(official_plugin.manifest_id(), "villagefolk");
    assert_eq!(official_plugin.version, "1.0.1");
    assert_eq!(official_plugin.sha256, sha('b'));
    assert_eq!(official_plugin.icon, "pages/0NGqlII7/icon.png");
    assert!(official_plugin.download_url.is_some());
    assert!(official_plugin.official);
    let bad_icon = wizard
        .catalog_plugins()
        .into_iter()
        .find(|p| p.id == "BADICON1")
        .expect("merged bad icon plugin");
    assert!(bad_icon.icon.is_empty());

    let app = wizard.clone().router();
    let token = wizard.issue_bootstrap_token().unwrap();
    let host = "127.0.0.1:8137";
    let origin = "http://127.0.0.1:8137";
    let req = Request::builder()
        .method("POST")
        .uri("/api/setup/bootstrap")
        .header("host", host)
        .header("origin", origin)
        .header("content-type", "application/json")
        .body(Body::from(json!({"token": token}).to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cookie = res
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let csrf = v["csrf_token"].as_str().unwrap().to_string();

    let req = Request::builder()
        .method("POST")
        .uri("/api/setup/step/1")
        .header("host", host)
        .header("origin", origin)
        .header("content-type", "application/json")
        .header("cookie", &cookie)
        .header("x-sunrise-csrf", &csrf)
        .body(Body::from(
            json!({"profile": "small", "mode": "vanilla"}).to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let req = Request::builder()
        .method("GET")
        .uri("/wizard")
        .header("host", host)
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let page = String::from_utf8(
        axum::body::to_bytes(res.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(page.contains("Villagefolk"));
    assert!(page.contains("0NGqlII7"));
    assert!(page.contains("src=\"/wizard/icon/0NGqlII7\""));
    assert!(page.contains("Give every villager a name to remember."));

    let req = Request::builder()
        .method("GET")
        .uri("/wizard/icon/0NGqlII7")
        .header("host", host)
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("content-type").unwrap(), "image/png");
    assert_eq!(
        res.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
}
