use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;
use laravel_rust_mobile_auth::{
    MobileAuthError, MobileAuthService, MobileAuthServiceProvider, MobilePlatform,
    is_valid_pkce_challenge, sha256_b64url,
};

fn configure(redirects: &'static str) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("MOBILE_AUTH_TOKEN_PREFIX", "gms_"),
            ("MOBILE_AUTH_REDIRECT_URIS", redirects),
        ])
        .with_providers(|providers| {
            providers.add(MobileAuthServiceProvider);
        })
        .refresh_database()
}

fn create() -> Application {
    configure("so.gifs.app://auth/callback,com.example.app:/cb").create()
}

fn create_default_empty_redirects() -> Application {
    configure("").create()
}

#[test]
fn verifies_rfc7636_golden_vector_and_canonical_challenge() {
    // RFC 7636 Appendix B test vector.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(sha256_b64url(verifier), expected);
    assert!(is_valid_pkce_challenge(expected));
    // Non-canonical trailing bits must be rejected.
    assert!(!is_valid_pkce_challenge("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"));
}

#[laravel::test(app = create_default_empty_redirects)]
async fn empty_redirect_allowlist_fails_closed(app: Application) -> laravel::Result<()> {
    let svc = app.resolve::<MobileAuthService>().await;
    let challenge = sha256_b64url("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

    assert!(!svc.is_allowed_redirect_uri("https://evil.example/cb"));
    assert!(!svc.is_allowed_redirect_uri("so.gifs.app://auth/callback"));

    let err = svc
        .issue_auth_code("42", "https://evil.example/cb", &challenge)
        .await;
    assert!(matches!(err, Err(MobileAuthError::InvalidRedirectUri)));
    Ok(())
}

#[laravel::test(app = create)]
async fn pkce_atomic_exchange_redaction_and_full_revocation(
    app: Application,
) -> laravel::Result<()> {
    let svc = app.resolve::<MobileAuthService>().await;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = sha256_b64url(verifier);

    // Reject unregistered redirect URIs.
    assert!(matches!(
        svc.issue_auth_code("42", "https://evil.example/cb", &challenge).await,
        Err(MobileAuthError::InvalidRedirectUri)
    ));

    // Issue code for RFC 8252 single-slash URI as well.
    let code = svc
        .issue_auth_code("42", "com.example.app:/cb", &challenge)
        .await
        .expect("issue code");

    // Wrong verifier fails without burning the legitimate code.
    assert!(matches!(
        svc.exchange_code_for_session(
            &code,
            "com.example.app:/cb",
            "wrong-verifier-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            MobilePlatform::Ios,
            None,
        )
        .await,
        Err(MobileAuthError::InvalidCode)
    ));

    // Transactional exchange atomically consumes code and issues gms_ session.
    let (user_id, issued) = svc
        .exchange_code_for_session(
            &code,
            "com.example.app:/cb",
            verifier,
            MobilePlatform::Ios,
            Some("iPhone 17\x00Pro".into()),
        )
        .await
        .expect("atomic exchange");
    assert_eq!(user_id, "42");
    assert!(issued.token.starts_with("gms_"));

    // Debug output NEVER leaks live bearer token.
    assert!(!format!("{issued:?}").contains(&issued.token));

    // Replay of consumed code fails.
    assert!(matches!(
        svc.redeem_auth_code(&code, "com.example.app:/cb", verifier).await,
        Err(MobileAuthError::InvalidCode)
    ));

    let resolved = svc
        .resolve_session(&issued.token)
        .await?
        .expect("active session");
    assert_eq!(resolved.user_id, "42");
    assert_eq!(resolved.platform, MobilePlatform::Ios);
    assert!(!format!("{resolved:?}").contains(&issued.token));

    // Revoke by session_id without needing raw bearer token.
    assert!(svc.revoke_session_by_id(resolved.session_id).await?);
    assert!(svc.resolve_session(&issued.token).await?.is_none());

    // revoke_all_for_user invalidates BOTH sessions and pending auth codes, and is SQL-injection safe.
    let pending_code = svc
        .issue_auth_code("42", "so.gifs.app://auth/callback", &challenge)
        .await
        .expect("pending code");
    let _sess2 = svc
        .create_session("42", MobilePlatform::Android, None)
        .await
        .expect("session 2");
    let _inj = svc
        .create_session("99' OR '1'='1", MobilePlatform::Ios, None)
        .await
        .expect("injection-shaped user id");

    let cleared = svc.revoke_all_for_user("42").await?;
    assert_eq!(cleared, 2);
    assert!(matches!(
        svc.redeem_auth_code(&pending_code, "so.gifs.app://auth/callback", verifier)
            .await,
        Err(MobileAuthError::InvalidCode)
    ));

    let (_pruned_codes, _pruned_sessions) = svc.prune_expired().await?;
    Ok(())
}
