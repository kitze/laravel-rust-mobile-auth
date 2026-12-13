use laravel::config::Section;
use url::Url;

pub const MAX_REDIRECT_URI_BYTES: usize = 255;

#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct MobileAuthConfig {
    /// Opaque bearer token prefix (1..=24 printable non-whitespace ASCII bytes).
    #[env("MOBILE_AUTH_TOKEN_PREFIX", default = "mob_")]
    pub token_prefix: String,

    /// Comma-separated allowlist of exact native redirect URIs (e.g. `com.example.app:/callback`).
    /// Empty denies ALL authorization code issuance (fail-closed).
    #[env("MOBILE_AUTH_REDIRECT_URIS", default = "")]
    pub allowed_redirect_uris_raw: String,

    #[env("MOBILE_AUTH_CODE_TTL_SECS", default = 300)]
    pub code_ttl_secs: i64,

    /// Sliding idle session lifetime in seconds (default 60 days).
    #[env("MOBILE_AUTH_SESSION_TTL_SECS", default = 5184000)]
    pub session_ttl_secs: i64,

    /// Hard absolute session lifetime anchored to `created_at` (default 180 days).
    #[env("MOBILE_AUTH_SESSION_MAX_LIFETIME_SECS", default = 15552000)]
    pub session_max_lifetime_secs: i64,

    /// Minimum interval between sliding-expiry writes (default 24 hours).
    #[env("MOBILE_AUTH_RENEW_AFTER_SECS", default = 86400)]
    pub renew_after_secs: i64,

    #[env("APP_NAME", default = "laravel-app")]
    pub app_name: String,
}

impl MobileAuthConfig {
    pub fn validate(&self) -> Result<Vec<String>, String> {
        let prefix = self.token_prefix.as_str();
        if prefix.is_empty()
            || prefix.len() > 24
            || !prefix.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
            })
        {
            return Err(
                "MOBILE_AUTH_TOKEN_PREFIX must contain 1..=24 valid HTTP Bearer token characters"
                    .into(),
            );
        }
        if self.code_ttl_secs < 30 || self.code_ttl_secs > 3600 {
            return Err("MOBILE_AUTH_CODE_TTL_SECS must be between 30 and 3600".into());
        }
        if self.session_ttl_secs < 60 {
            return Err("MOBILE_AUTH_SESSION_TTL_SECS must be at least 60".into());
        }
        if self.session_max_lifetime_secs < self.session_ttl_secs {
            return Err(
                "MOBILE_AUTH_SESSION_MAX_LIFETIME_SECS must be >= MOBILE_AUTH_SESSION_TTL_SECS"
                    .into(),
            );
        }
        if self.renew_after_secs <= 0 || self.renew_after_secs >= self.session_ttl_secs {
            return Err(
                "MOBILE_AUTH_RENEW_AFTER_SECS must be > 0 and < MOBILE_AUTH_SESSION_TTL_SECS"
                    .into(),
            );
        }

        let now = laravel::time::Timestamp::now().as_second();
        for (name, seconds) in [
            ("MOBILE_AUTH_SESSION_TTL_SECS", self.session_ttl_secs),
            (
                "MOBILE_AUTH_SESSION_MAX_LIFETIME_SECS",
                self.session_max_lifetime_secs,
            ),
        ] {
            let forward_ok = now
                .checked_add(seconds)
                .and_then(|secs| laravel::time::Timestamp::from_second(secs).ok())
                .is_some();
            if !forward_ok {
                return Err(format!("{name} exceeds the supported timestamp range"));
            }
        }
        let cutoff_ok = now
            .checked_sub(self.session_max_lifetime_secs)
            .and_then(|secs| laravel::time::Timestamp::from_second(secs).ok())
            .is_some();
        if !cutoff_ok {
            return Err(
                "MOBILE_AUTH_SESSION_MAX_LIFETIME_SECS exceeds the supported timestamp range"
                    .into(),
            );
        }

        let mut uris = Vec::new();
        for raw in self
            .allowed_redirect_uris_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if raw.len() > MAX_REDIRECT_URI_BYTES {
                return Err(format!("Redirect URI exceeds {MAX_REDIRECT_URI_BYTES} bytes"));
            }
            let parsed = Url::parse(raw)
                .map_err(|_| format!("Invalid redirect URI in MOBILE_AUTH_REDIRECT_URIS: {raw}"))?;
            if !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(format!(
                    "Redirect URI must not contain userinfo or fragments: {raw}"
                ));
            }
            if !uris.iter().any(|existing: &String| existing == raw) {
                uris.push(raw.to_owned());
            }
        }
        Ok(uris)
    }

    pub fn allowed_redirect_uris(&self) -> Vec<String> {
        self.validate().unwrap_or_default()
    }
}
