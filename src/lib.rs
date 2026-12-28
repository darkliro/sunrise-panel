#![forbid(unsafe_code)]

pub mod alerts;
pub mod auth;
pub mod config;
pub mod doctor;
pub mod host;
pub mod html;
pub mod identity;
pub mod mutations;
pub mod rbac;
pub mod routes;
pub mod state;
pub mod store;
pub mod wire;
pub mod world;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn build_hash() -> String {
    option_env!("SUNRISE_PANEL_BUILD_HASH")
        .unwrap_or("local")
        .to_string()
}
