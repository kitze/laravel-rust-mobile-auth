use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::db;
use laravel::http::Request;
use laravel::model::create;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::{MAX_REDIRECT_URI_BYTES, MobileAuthConfig};
use crate::models::{MobileAuthCode, MobileSession};

const RANDOM_TOKEN_LEN: usize = 43;
const MAX_USER_ID_BYTES: usize = 128;
const MAX_DEVICE_NAME_CHARS: usize = 100;
const MAX_LABEL_CHARS: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MobilePlatform {
    Ios,
    Android,
}

impl MobilePlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Android => "android",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ios" => Some(Self::Ios),
            "android" => Some(Self::Android),
            _ => None,
        }
    }
}

/// Returned once when a mobile session is minted. `Debug` intentionally redacts `token`.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedMobileSession {
    pub session_id: i64,
    pub token: String,
    pub expires_at: Timestamp,
}

impl fmt::Debug for IssuedMobileSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedMobileSession")
            .field("session_id", &self.session_id)
            .field("expires_at", &self.expires_at)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Authenticated mobile session metadata. Deliberately omits the raw bearer token.
#[derive(Debug, Clone)]
pub struct ResolvedMobileSession {
    pub session_id: i64,
    pub user_id: String,
    pub platform: MobilePlatform,
}

#[derive(Debug, Clone)]
pub enum MobileAuthOutcome {
    Missing,
    Invalid,
    Valid(ResolvedMobileSession),
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MobileAuthError {
    #[error("mobile auth configuration is invalid: {0}")]
    InvalidConfig(String),
    #[error("redirect_uri is not registered")]
    InvalidRedirectUri,
    #[error("invalid user_id")]
    InvalidUserId,
    #[error("invalid PKCE code_challenge")]
    InvalidChallenge,
    #[error("invalid PKCE code_verifier")]
    InvalidVerifier,
    #[error("sign-in code is invalid or expired")]
    InvalidCode,
    #[error("mobile auth storage operation failed")]
    Storage(laravel::Error),
}

impl From<laravel::Error> for MobileAuthError {
    fn from(err: laravel::Error) -> Self {
        tracing::error!(error = %err, "Mobile auth storage operation failed");
        Self::Storage(err)
    }
}

pub fn sha256_b64url(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

pub fn is_valid_pkce_verifier(verifier: &str) -> bool {
    let len = verifier.len();
    (43..=128).contains(&len)
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Validates canonical 32-byte unpadded base64url SHA-256 PKCE challenges (RFC 7636).
pub fn is_valid_pkce_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && URL_SAFE_NO_PAD
            .decode(challenge)
            .map(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(&bytes) == challenge)
            .unwrap_or(false)
}

fn sanitize_device_name(raw: Option<String>) -> Option<String> {
    let cleaned: String = raw?
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_DEVICE_NAME_CHARS)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[derive(Debug, Clone)]
pub struct MobileAuthService {
    config: MobileAuthConfig,
    allowed_redirect_uris: Vec<String>,
    config_error: Option<String>,
}

impl MobileAuthService {
    pub fn new(config: MobileAuthConfig) -> Self {
        match config.validate() {
            Ok(uris) => Self {
                config,
                allowed_redirect_uris: uris,
                config_error: None,
            },
            Err(err) => {
                tracing::error!(error = %err, "Invalid MobileAuthConfig");
                Self {
                    config,
                    allowed_redirect_uris: Vec::new(),
                    config_error: Some(err),
                }
            }
        }
    }

    pub fn try_new(config: MobileAuthConfig) -> Result<Self, MobileAuthError> {
        let uris = config
            .validate()
            .map_err(MobileAuthError::InvalidConfig)?;
        Ok(Self {
            config,
            allowed_redirect_uris: uris,
            config_error: None,
        })
    }

    pub fn config(&self) -> &MobileAuthConfig {
        &self.config
    }

    fn ensure_valid_config(&self) -> Result<(), MobileAuthError> {
        if let Some(err) = &self.config_error {
            return Err(MobileAuthError::InvalidConfig(err.clone()));
        }
        Ok(())
    }

    /// Strict exact allowlist check. Empty allowlist ALWAYS denies (`false`, fail-closed).
    pub fn is_allowed_redirect_uri(&self, uri: &str) -> bool {
        if self.config_error.is_some()
            || uri.is_empty()
            || uri.len() > MAX_REDIRECT_URI_BYTES
            || self.allowed_redirect_uris.is_empty()
        {
            return false;
        }
        self.allowed_redirect_uris.iter().any(|allowed| allowed == uri)
    }

    fn is_plausible_bearer(&self, token: &str) -> bool {
        let expected_len = self.config.token_prefix.len() + RANDOM_TOKEN_LEN;
        token.len() == expected_len
            && token.starts_with(&self.config.token_prefix)
            && token[self.config.token_prefix.len()..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }

    /// Case-insensitively extracts a borrowed bearer token matching the configured prefix & shape.
    pub fn parse_bearer<'a>(&self, request: &'a Request) -> Option<&'a str> {
        let header = request.header("authorization")?.trim();
        if !header
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        {
            return None;
        }
        let token = header[7..].trim();
        if self.is_plausible_bearer(token) {
            Some(token)
        } else {
            None
        }
    }

    pub async fn issue_auth_code(
        &self,
        user_id: impl Into<String>,
        redirect_uri: &str,
        code_challenge: &str,
    ) -> Result<String, MobileAuthError> {
        self.ensure_valid_config()?;
        let user_id = user_id.into();
        if user_id.trim().is_empty() || user_id.len() > MAX_USER_ID_BYTES {
            return Err(MobileAuthError::InvalidUserId);
        }
        if !self.is_allowed_redirect_uri(redirect_uri) {
            return Err(MobileAuthError::InvalidRedirectUri);
        }
        if !is_valid_pkce_challenge(code_challenge) {
            return Err(MobileAuthError::InvalidChallenge);
        }

        let now = laravel::now().timestamp();
        let exp_secs = now
            .as_second()
            .checked_add(self.config.code_ttl_secs)
            .ok_or_else(|| MobileAuthError::InvalidConfig("code_ttl_secs overflow".into()))?;
        let expires_at = Timestamp::from_second(exp_secs)
            .map_err(|_| MobileAuthError::InvalidConfig("invalid code expiry timestamp".into()))?;

        let raw_code = laravel::str::random(RANDOM_TOKEN_LEN);
        let code_hash = format!("mobile-code:{}", sha256_b64url(&raw_code));

        create!(MobileAuthCode {
            code_hash,
            user_id,
            redirect_uri: redirect_uri.to_owned(),
            code_challenge: code_challenge.to_owned(),
            expires_at,
        })
        .await?;

        Ok(raw_code)
    }

    /// Verifies redirect URI and PKCE S256 bindings BEFORE atomically consuming the code
    /// (`DELETE WHERE id = ... AND expires_at > now`), ensuring concurrent redeems yield at most
    /// one winner and malformed/wrong proofs cannot invalidate an innocent user's pending code.
    pub async fn redeem_auth_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<String, MobileAuthError> {
        self.ensure_valid_config()?;
        if !is_valid_pkce_verifier(code_verifier) {
            return Err(MobileAuthError::InvalidVerifier);
        }
        if code.len() != RANDOM_TOKEN_LEN || !code.is_ascii() {
            return Err(MobileAuthError::InvalidCode);
        }

        let code_hash = format!("mobile-code:{}", sha256_b64url(code));
        let Some(row) =
            MobileAuthCode::first_where(MobileAuthCode::code_hash.eq(&code_hash)).await?
        else {
            return Err(MobileAuthError::InvalidCode);
        };

        let now = laravel::now().timestamp();
        if row.expires_at <= now || row.redirect_uri != redirect_uri {
            return Err(MobileAuthError::InvalidCode);
        }

        let computed = sha256_b64url(code_verifier);
        let matches = computed.len() == row.code_challenge.len()
            && computed.as_bytes().ct_eq(row.code_challenge.as_bytes()).unwrap_u8() == 1;
        if !matches {
            return Err(MobileAuthError::InvalidCode);
        }

        let row_id = row.id;
        let deleted = db::query!(
            "DELETE FROM mobile_auth_codes WHERE id = {row_id} AND expires_at > {now}"
        )
        .delete()
        .await?;
        if deleted != 1 {
            return Err(MobileAuthError::InvalidCode);
        }

        Ok(row.user_id)
    }

    /// Atomically verifies + consumes an authorization code and creates a new mobile session
    /// inside a single database transaction (prevents losing the code if session insert fails).
    pub async fn exchange_code_for_session(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
        platform: MobilePlatform,
        device_name: Option<String>,
    ) -> Result<(String, IssuedMobileSession), MobileAuthError> {
        self.ensure_valid_config()?;
        if !is_valid_pkce_verifier(code_verifier) {
            return Err(MobileAuthError::InvalidVerifier);
        }
        if code.len() != RANDOM_TOKEN_LEN || !code.is_ascii() {
            return Err(MobileAuthError::InvalidCode);
        }

        let code_hash = format!("mobile-code:{}", sha256_b64url(code));
        let session_ttl_secs = self.config.session_ttl_secs;

        let clean_device = sanitize_device_name(device_name);
        let label = self.build_session_label(platform, clean_device.as_deref());
        let token = format!(
            "{}{}",
            self.config.token_prefix,
            laravel::str::random(RANDOM_TOKEN_LEN)
        );
        let token_hash = format!("mobile:{}", sha256_b64url(&token));
        let platform_str = platform.as_str().to_owned();

        let tx_result: Result<Option<(String, i64, Timestamp)>, laravel::Error> = db::transaction(async |tx| {
            let row = db::query!(
                tx,
                "SELECT id, user_id, redirect_uri, code_challenge, expires_at
                 FROM mobile_auth_codes
                 WHERE code_hash = {code_hash}
                 LIMIT 1"
            )
            .select_one()
            .await?;

            let Some(row) = row else {
                return Ok(None);
            };
            let row_id: i64 = row.try_get("id")?;
            let user_id: String = row.try_get("user_id")?;
            let stored_redirect: String = row.try_get("redirect_uri")?;
            let stored_challenge: String = row.try_get("code_challenge")?;
            let code_expires_at: Timestamp = row.try_get("expires_at")?;

            // Sample clock inside the transaction after fetching the code so connection/lock waits
            // cannot extend code lifetime past expiry.
            let now = laravel::now().timestamp();
            if code_expires_at <= now || stored_redirect != redirect_uri {
                return Ok(None);
            }

            let computed = sha256_b64url(code_verifier);
            let pkce_ok = computed.len() == stored_challenge.len()
                && computed.as_bytes().ct_eq(stored_challenge.as_bytes()).unwrap_u8() == 1;
            if !pkce_ok {
                return Ok(None);
            }

            let exp_secs = now
                .as_second()
                .checked_add(session_ttl_secs)
                .ok_or_else(|| laravel::Error::msg("session_ttl_secs overflow"))?;
            let session_expires_at = Timestamp::from_second(exp_secs)
                .map_err(|_| laravel::Error::msg("invalid session expiry"))?;

            let deleted = db::query!(
                tx,
                "DELETE FROM mobile_auth_codes WHERE id = {row_id} AND expires_at > {now}"
            )
            .delete()
            .await?;
            if deleted != 1 {
                return Ok(None);
            }

            db::query!(
                tx,
                "INSERT INTO mobile_sessions
                 (token_hash, user_id, platform, device_name, user_agent, expires_at, created_at, updated_at)
                 VALUES ({token_hash}, {user_id}, {platform_str}, {clean_device}, {label}, {session_expires_at}, {now}, {now})"
            )
            .insert()
            .await?;

            let session_id = db::query!(
                tx,
                "SELECT id FROM mobile_sessions WHERE token_hash = {token_hash} LIMIT 1"
            )
            .scalar::<i64>()
            .await?
            .unwrap_or(0);

            Ok(Some((user_id, session_id, session_expires_at)))
        })
        .await;

        let Some((user_id, session_id, session_expires_at)) = tx_result? else {
            return Err(MobileAuthError::InvalidCode);
        };

        Ok((
            user_id,
            IssuedMobileSession {
                session_id,
                token,
                expires_at: session_expires_at,
            },
        ))
    }

    fn build_session_label(&self, platform: MobilePlatform, device: Option<&str>) -> String {
        let raw = match device {
            Some(d) => format!("{} {} ({d})", self.config.app_name, platform.as_str()),
            None => format!("{} {}", self.config.app_name, platform.as_str()),
        };
        raw.chars()
            .filter(|c| !c.is_control())
            .take(MAX_LABEL_CHARS)
            .collect()
    }

    pub async fn create_session(
        &self,
        user_id: impl Into<String>,
        platform: MobilePlatform,
        device_name: Option<String>,
    ) -> Result<IssuedMobileSession, MobileAuthError> {
        self.ensure_valid_config()?;
        let user_id = user_id.into();
        if user_id.trim().is_empty() || user_id.len() > MAX_USER_ID_BYTES {
            return Err(MobileAuthError::InvalidUserId);
        }

        let token = format!(
            "{}{}",
            self.config.token_prefix,
            laravel::str::random(RANDOM_TOKEN_LEN)
        );
        let token_hash = format!("mobile:{}", sha256_b64url(&token));
        let now = laravel::now().timestamp();
        let exp_secs = now
            .as_second()
            .checked_add(self.config.session_ttl_secs)
            .ok_or_else(|| MobileAuthError::InvalidConfig("session_ttl_secs overflow".into()))?;
        let expires_at = Timestamp::from_second(exp_secs)
            .map_err(|_| MobileAuthError::InvalidConfig("invalid session expiry".into()))?;

        let clean_device = sanitize_device_name(device_name);
        let label = self.build_session_label(platform, clean_device.as_deref());

        let record = create!(MobileSession {
            token_hash,
            user_id,
            platform: platform.as_str().to_owned(),
            device_name: clean_device,
            user_agent: Some(label),
            expires_at,
        })
        .await?;

        Ok(IssuedMobileSession {
            session_id: record.id,
            token,
            expires_at,
        })
    }

    /// Resolves a live bearer token, enforcing both idle expiry and hard absolute lifetime
    /// (`created_at + session_max_lifetime_secs`), with conditional single-writer sliding renewal.
    pub async fn resolve_session(
        &self,
        token: &str,
    ) -> laravel::Result<Option<ResolvedMobileSession>> {
        self.resolve_session_at(token, laravel::now().timestamp())
            .await
    }

    /// Deterministic variant of [`Self::resolve_session`] evaluated at an explicit timestamp.
    pub async fn resolve_session_at(
        &self,
        token: &str,
        now: Timestamp,
    ) -> laravel::Result<Option<ResolvedMobileSession>> {
        if self.config_error.is_some() || !self.is_plausible_bearer(token) {
            return Ok(None);
        }
        let token_hash = format!("mobile:{}", sha256_b64url(token));
        let Some(session) =
            MobileSession::first_where(MobileSession::token_hash.eq(&token_hash)).await?
        else {
            return Ok(None);
        };

        let max_exp_secs = session
            .created_at
            .as_second()
            .saturating_add(self.config.session_max_lifetime_secs);

        if now.as_second() >= max_exp_secs {
            let sid = session.id;
            let _ = db::query!("DELETE FROM mobile_sessions WHERE id = {sid}")
                .delete()
                .await;
            return Ok(None);
        }

        if session.expires_at <= now {
            let sid = session.id;
            // Guard deletion against a concurrent sliding renewal so a stale read never revokes a live session.
            let _ = db::query!(
                "DELETE FROM mobile_sessions WHERE id = {sid} AND expires_at <= {now}"
            )
            .delete()
            .await;
            return Ok(None);
        }

        let Some(platform) = MobilePlatform::parse(&session.platform) else {
            return Ok(None);
        };

        // Conditional sliding renewal at most once per renew_after_secs, clamped to absolute lifetime.
        if now.as_second().saturating_sub(session.updated_at.as_second())
            >= self.config.renew_after_secs
        {
            let desired_secs = now
                .as_second()
                .saturating_add(self.config.session_ttl_secs)
                .min(max_exp_secs);
            if desired_secs > session.expires_at.as_second()
                && let Ok(next_exp) = Timestamp::from_second(desired_secs)
            {
                let sid = session.id;
                let prev_updated = session.updated_at;
                if let Err(err) = db::query!(
                    "UPDATE mobile_sessions
                     SET expires_at = {next_exp}, updated_at = {now}
                     WHERE id = {sid} AND expires_at > {now} AND updated_at = {prev_updated}"
                )
                .update()
                .await
                {
                    tracing::warn!(session_id = sid, error = %err, "Failed sliding mobile session renewal");
                }
            }
        }

        Ok(Some(ResolvedMobileSession {
            session_id: session.id,
            user_id: session.user_id,
            platform,
        }))
    }

    pub async fn authenticate_request(
        &self,
        request: &Request,
    ) -> laravel::Result<MobileAuthOutcome> {
        let Some(raw_header) = request.headers().get("authorization") else {
            return Ok(MobileAuthOutcome::Missing);
        };
        let Ok(header) = raw_header.to_str() else {
            return Ok(MobileAuthOutcome::Invalid);
        };
        let Some(token) = self.parse_bearer(request) else {
            // Distinguish missing header from malformed/unmatched authorization header.
            if header.trim().is_empty() {
                return Ok(MobileAuthOutcome::Missing);
            }
            return Ok(MobileAuthOutcome::Invalid);
        };

        match self.resolve_session(token).await? {
            Some(session) => Ok(MobileAuthOutcome::Valid(session)),
            None => Ok(MobileAuthOutcome::Invalid),
        }
    }

    pub async fn resolve_request(
        &self,
        request: &Request,
    ) -> laravel::Result<Option<ResolvedMobileSession>> {
        let Some(token) = self.parse_bearer(request) else {
            return Ok(None);
        };
        self.resolve_session(token).await
    }

    pub async fn revoke_session(&self, token: &str) -> laravel::Result<bool> {
        let token_hash = format!("mobile:{}", sha256_b64url(token));
        let deleted = db::query!("DELETE FROM mobile_sessions WHERE token_hash = {token_hash}")
            .delete()
            .await?;
        Ok(deleted > 0)
    }

    pub async fn revoke_session_by_id(&self, session_id: i64) -> laravel::Result<bool> {
        let deleted = db::query!("DELETE FROM mobile_sessions WHERE id = {session_id}")
            .delete()
            .await?;
        Ok(deleted > 0)
    }

    /// Revokes BOTH active mobile sessions and pending authorization codes for `user_id`.
    pub async fn revoke_all_for_user(&self, user_id: &str) -> laravel::Result<u64> {
        let codes = db::query!("DELETE FROM mobile_auth_codes WHERE user_id = {user_id}")
            .delete()
            .await?;
        let sessions = db::query!("DELETE FROM mobile_sessions WHERE user_id = {user_id}")
            .delete()
            .await?;
        Ok(codes + sessions)
    }

    /// Prunes expired authorization codes and expired sessions (both idle-expired and
    /// absolute-lifetime-expired per `session_max_lifetime_secs`).
    pub async fn prune_expired(&self) -> laravel::Result<(u64, u64)> {
        if let Some(err) = &self.config_error {
            return Err(laravel::Error::msg(format!(
                "mobile auth configuration is invalid: {err}"
            )));
        }
        let now = laravel::now().timestamp();
        let absolute_cutoff_secs = now
            .as_second()
            .checked_sub(self.config.session_max_lifetime_secs)
            .ok_or_else(|| laravel::Error::msg("session_max_lifetime_secs cutoff underflow"))?;
        let absolute_cutoff = Timestamp::from_second(absolute_cutoff_secs)
            .map_err(|_| laravel::Error::msg("invalid absolute retention cutoff timestamp"))?;

        let codes = db::query!("DELETE FROM mobile_auth_codes WHERE expires_at <= {now}")
            .delete()
            .await?;
        let sessions = db::query!(
            "DELETE FROM mobile_sessions WHERE expires_at <= {now} OR created_at <= {absolute_cutoff}"
        )
        .delete()
        .await?;
        Ok((codes, sessions))
    }
}
