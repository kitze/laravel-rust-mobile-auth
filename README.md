# laravel-rust-mobile-auth

PKCE S256 one-time authorization code primitive and hashed opaque bearer sessions for native SwiftUI and Jetpack Compose apps backed by **Laravel for Rust** (`laravel-rust >= 0.1.6`).

## Features

- Embedded database migrations (`mobile_auth_codes`, `mobile_sessions`) with SHA-256 hashed credentials (`#[serde(skip)]` on hash columns).
- **Default-deny** exact redirect URI allowlist (`MOBILE_AUTH_REDIRECT_URIS` must be explicitly configured; empty denies all issuance).
- Strict RFC 7636 PKCE verifier & canonical 32-byte base64url challenge validation with constant-time comparison.
- Atomic transactional `exchange_code_for_session` that verifies redirect + PKCE bindings before consuming the code (`DELETE ... WHERE expires_at > now`) and creating the session in a single transaction.
- Sliding idle session renewal (`MOBILE_AUTH_RENEW_AFTER_SECS`) capped by a hard absolute lifetime (`MOBILE_AUTH_SESSION_MAX_LIFETIME_SECS`, default 180 days).
- Redacted `Debug` on `IssuedMobileSession`; `ResolvedMobileSession` never carries the raw bearer token (revoke via `revoke_session_by_id`).
- `revoke_all_for_user` clears **both** active sessions and pending auth codes; `prune_expired` cleans expired rows for scheduled jobs.
- `#![forbid(unsafe_code)]`.

## Install

```toml
[dependencies]
laravel-rust-mobile-auth = { git = "https://github.com/kitze/laravel-rust-mobile-auth" }
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `MOBILE_AUTH_TOKEN_PREFIX` | `mob_` | Printable ASCII prefix (1..=24 bytes, e.g. `gms_`). |
| `MOBILE_AUTH_REDIRECT_URIS` | `""` | **Required.** Comma-separated exact native callback URIs (prefer Universal Links / App Links or reverse-DNS custom schemes). |
| `MOBILE_AUTH_CODE_TTL_SECS` | `300` | Authorization code TTL (30..=3600s). |
| `MOBILE_AUTH_SESSION_TTL_SECS` | `5184000` | Sliding idle TTL (default 60 days). |
| `MOBILE_AUTH_SESSION_MAX_LIFETIME_SECS` | `15552000` | Hard absolute TTL anchored to `created_at` (default 180 days). |
| `MOBILE_AUTH_RENEW_AFTER_SECS` | `86400` | Minimum interval between sliding-expiry writes (default 24h). |

## License

MIT — see [LICENSE](LICENSE).
