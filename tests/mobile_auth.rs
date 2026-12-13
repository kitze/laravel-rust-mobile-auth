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
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.get(
                    "/probe-non-ascii",
                    |svc: Inject<MobileAuthService>, mut request: Request| async move {
                        request.headers_mut().insert(
                            laravel::http::header::AUTHORIZATION,
                            laravel::http::HeaderValue::from_bytes(b"Bearer \xff\xfe").unwrap(),
                        );
                        let outcome = match svc.authenticate_request(&request).await? {
                            laravel_rust_mobile_auth::MobileAuthOutcome::Missing => "missing",
                            laravel_rust_mobile_auth::MobileAuthOutcome::Invalid => "invalid",
                            laravel_rust_mobile_auth::MobileAuthOutcome::Valid(_) => "valid",
                        };
                        Ok::<_, laravel::Error>(outcome)
                    },
                );
            });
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

#[laravel::test(app = create)]
async fn renews_at_exact_renew_after_boundary_and_marks_non_ascii_auth_invalid(
    app: Application,
) -> laravel::Result<()> {
    use laravel::db;
    use laravel::testing::prelude::*;
    use laravel::time::Timestamp;
    use laravel_rust_mobile_auth::MobileAuthConfig;

    let mut cfg = MobileAuthConfig::default();
    cfg.token_prefix = "gms_".into();
    cfg.allowed_redirect_uris_raw = "com.example.app:/cb".into();
    cfg.session_ttl_secs = 120;
    cfg.session_max_lifetime_secs = 600;
    cfg.renew_after_secs = 59;
    let svc = MobileAuthService::try_new(cfg).expect("valid config");

    let issued = svc
        .create_session("55", MobilePlatform::Ios, None)
        .await
        .expect("create session");

    // Test exact renewal boundaries deterministically using resolve_session_at with a fixed clock.
    let base_secs = laravel::now().timestamp().as_second();
    let created_at = Timestamp::from_second(base_secs - 100).unwrap();
    let updated_at = Timestamp::from_second(base_secs).unwrap();
    let initial_expires = Timestamp::from_second(base_secs + 120).unwrap();
    let sid = issued.session_id;
    db::query!(
        "UPDATE mobile_sessions SET created_at = {created_at}, updated_at = {updated_at}, expires_at = {initial_expires} WHERE id = {sid}"
    )
    .update()
    .await?;

    // Elapsed = renew_after_secs - 1 (58s): must NOT renew.
    let before_boundary = Timestamp::from_second(base_secs + 58).unwrap();
    assert!(
        svc.resolve_session_at(&issued.token, before_boundary)
            .await?
            .is_some()
    );
    let unchanged_expires: Timestamp =
        db::query!("SELECT expires_at FROM mobile_sessions WHERE id = {sid}")
            .scalar()
            .await?
            .expect("session row");
    assert_eq!(unchanged_expires.as_second(), initial_expires.as_second());

    // Elapsed = renew_after_secs (59s): MUST renew forward to base_secs + 59 + 120.
    let at_boundary = Timestamp::from_second(base_secs + 59).unwrap();
    assert!(
        svc.resolve_session_at(&issued.token, at_boundary)
            .await?
            .is_some()
    );
    let renewed_expires: Timestamp =
        db::query!("SELECT expires_at FROM mobile_sessions WHERE id = {sid}")
            .scalar()
            .await?
            .expect("session row");
    assert_eq!(renewed_expires.as_second(), base_secs + 59 + 120);

    // Elapsed = renew_after_secs + 1 (60s after updated_at = base_secs + 59): MUST renew again.
    let after_boundary = Timestamp::from_second(base_secs + 59 + 60).unwrap();
    assert!(
        svc.resolve_session_at(&issued.token, after_boundary)
            .await?
            .is_some()
    );
    let second_renewed_expires: Timestamp =
        db::query!("SELECT expires_at FROM mobile_sessions WHERE id = {sid}")
            .scalar()
            .await?
            .expect("session row");
    assert_eq!(second_renewed_expires.as_second(), base_secs + 59 + 60 + 120);

    // Non-ASCII Authorization header must classify as Invalid, not Missing.
    let res = app.get("/api/probe-non-ascii").await;
    res.assert_ok();
    assert_eq!(res.text(), "invalid");

    Ok(())
}

#[test]
fn config_validates_bearer_prefixes_and_representable_session_lifetimes() {
    use laravel_rust_mobile_auth::MobileAuthConfig;

    for valid_prefix in ["mob_", "mobile-", "app.v1_", "A~B+C/1"] {
        let mut cfg = MobileAuthConfig::default();
        cfg.token_prefix = valid_prefix.into();
        assert!(
            MobileAuthService::try_new(cfg).is_ok(),
            "expected valid prefix {valid_prefix:?}"
        );
    }

    for invalid_prefix in ["", "mobile:", "app=", "app,", "mob token", "a".repeat(25).as_str()] {
        let mut cfg = MobileAuthConfig::default();
        cfg.token_prefix = invalid_prefix.into();
        assert!(
            matches!(
                MobileAuthService::try_new(cfg),
                Err(MobileAuthError::InvalidConfig(_))
            ),
            "expected invalid prefix {invalid_prefix:?}"
        );
    }

    // i64::MAX overflows addition with current timestamp.
    let mut overflow_cfg = MobileAuthConfig::default();
    overflow_cfg.session_ttl_secs = i64::MAX;
    overflow_cfg.session_max_lifetime_secs = i64::MAX;
    assert!(matches!(
        MobileAuthService::try_new(overflow_cfg),
        Err(MobileAuthError::InvalidConfig(_))
    ));

    // Value that fits in i64 but exceeds Timestamp's representable range (~+-9999 years).
    let mut out_of_range_cfg = MobileAuthConfig::default();
    out_of_range_cfg.session_ttl_secs = 1_000_000_000_000;
    out_of_range_cfg.session_max_lifetime_secs = 1_000_000_000_000;
    assert!(matches!(
        MobileAuthService::try_new(out_of_range_cfg),
        Err(MobileAuthError::InvalidConfig(_))
    ));
}

#[laravel::test(app = create)]
async fn prune_expired_enforces_shortened_absolute_max_lifetime(
    _app: Application,
) -> laravel::Result<()> {
    use laravel::db;
    use laravel::time::Timestamp;
    use laravel_rust_mobile_auth::MobileAuthConfig;

    let default_svc = MobileAuthService::try_new(MobileAuthConfig::default()).expect("default cfg");
    let old_session = default_svc
        .create_session("old-user", MobilePlatform::Ios, None)
        .await
        .expect("create old session");
    let fresh_session = default_svc
        .create_session("fresh-user", MobilePlatform::Android, None)
        .await
        .expect("create fresh session");

    let now_secs = laravel::now().timestamp().as_second();
    let eight_days_ago = Timestamp::from_second(now_secs - 8 * 86_400).unwrap();
    let thirty_days_future = Timestamp::from_second(now_secs + 30 * 86_400).unwrap();
    let old_id = old_session.session_id;
    db::query!(
        "UPDATE mobile_sessions SET created_at = {eight_days_ago}, expires_at = {thirty_days_future} WHERE id = {old_id}"
    )
    .update()
    .await?;

    // Shorten retention to 2-day idle TTL / 7-day absolute max lifetime.
    let mut short_cfg = MobileAuthConfig::default();
    short_cfg.session_ttl_secs = 2 * 86_400;
    short_cfg.session_max_lifetime_secs = 7 * 86_400;
    short_cfg.renew_after_secs = 3600;
    let short_svc = MobileAuthService::try_new(short_cfg).expect("short cfg");

    let (_pruned_codes, pruned_sessions) = short_svc.prune_expired().await?;
    assert_eq!(pruned_sessions, 1);
    assert!(short_svc.resolve_session(&old_session.token).await?.is_none());
    assert!(short_svc.resolve_session(&fresh_session.token).await?.is_some());

    Ok(())
}
