#![forbid(unsafe_code)]

pub mod alerts;
pub mod archive;
pub mod auth;
pub mod blocking;
pub mod catalog;
pub mod config;
pub mod config_form;
pub mod datapacks;
pub mod doctor;
pub mod e1e;
pub mod files;
pub mod fleet;
pub mod host;
pub mod html;
pub mod identity;
pub mod mods;
pub mod mutations;
pub mod opener;
pub mod permissions;
pub mod plugin_catalog;
pub mod plugin_snapshots;
pub mod proxy;
pub mod rbac;
pub mod resourcepacks;
pub mod rollback;
pub mod rolling;
pub mod routes;
pub mod server_api;
pub mod setup_wizard;
pub mod state;
pub mod store;
pub mod supervisor;
pub mod wire;
pub mod world;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn build_hash() -> String {
    option_env!("SUNRISE_PANEL_BUILD_HASH")
        .unwrap_or("local")
        .to_string()
}
