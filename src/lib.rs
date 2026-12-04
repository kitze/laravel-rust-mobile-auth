#![forbid(unsafe_code)]
//! PKCE S256 authorization code primitive and hashed opaque bearer sessions for native Swift/Kotlin
//! apps on Laravel for Rust.

pub mod config;
pub mod models;
pub mod service;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use crate::config::MobileAuthConfig;
pub use crate::models::{MobileAuthCode, MobileSession};
pub use crate::service::{
    IssuedMobileSession, MobileAuthError, MobileAuthOutcome, MobileAuthService, MobilePlatform,
    ResolvedMobileSession, is_valid_pkce_challenge, is_valid_pkce_verifier, sha256_b64url,
};

laravel::db::migrations!(fn migrations = "database/migrations");

pub struct MobileAuthServiceProvider;

impl ServiceProvider for MobileAuthServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations()
            .add(migrations());

        app.singleton(async |app| {
            let config = app.config().section::<MobileAuthConfig>().clone();
            Ok(MobileAuthService::new(config))
        });
    }
}
