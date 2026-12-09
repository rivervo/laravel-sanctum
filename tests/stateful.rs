mod common;

use common::create_user;
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_sanctum::{Sanctum, SanctumConfig};

const ORIGIN: &str = "http://localhost";

/// Logs the first user in through the session, and returns the response carrying its cookies.
async fn log_in(app: &Application) -> TestResponse {
    let response = app.post("/web/login").await;
    response.assert_ok();
    response
}

#[laravel::test(app = common::create)]
async fn requests_from_the_frontend_are_authenticated_by_the_session(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let login = log_in(&app).await;

    app.get("/web/user")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_see(&user.email);

    app.get("/api/user")
        .header("origin", ORIGIN)
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_see(&user.email);

    // The session's user gets a transient token with every ability...
    app.get("/api/token")
        .header("referer", "http://localhost/dashboard")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("transient", true)
        .assert_json_path("can_foo", true);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn requests_from_other_domains_are_stateless(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let login = log_in(&app).await;

    app.get("/api/user").with_cookies_from(&login).await.assert_status(401);

    app.get("/api/user")
        .header("origin", "https://evil.example")
        .with_cookies_from(&login)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn frontend_requests_are_protected_from_request_forgery(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let login = log_in(&app).await;

    app.post("/api/password")
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "cross-site")
        .with_cookies_from(&login)
        .await
        .assert_status(403)
        .assert_header("x-csrf-error", "token-mismatch");

    // With the token from the `XSRF-TOKEN` cookie, as an SPA's HTTP client sends it...
    let csrf = app.get("/sanctum/csrf-cookie").with_cookies_from(&login).await;
    let xsrf = csrf
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|cookie| cookie.strip_prefix("XSRF-TOKEN="))
        .and_then(|cookie| cookie.split(';').next())
        .map(percent_decode)
        .expect("the XSRF-TOKEN cookie");
    app.post("/api/password")
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "cross-site")
        .header("x-xsrf-token", &xsrf)
        .with_cookies_from(&csrf)
        .await
        .assert_ok();

    // A token request isn't stateful, so it needs no CSRF token...
    common::create_token(&user).await?;
    app.post("/api/user")
        .header("Authorization", "Bearer test")
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_session_stays_logged_in_when_a_sanctum_request_changes_the_password(
    app: Application,
) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let login = log_in(&app).await;

    let changed = app
        .post("/api/password")
        .header("origin", ORIGIN)
        .with_cookies_from(&login)
        .await;
    changed.assert_ok().assert_see(&user.email);

    app.get("/api/user")
        .header("origin", ORIGIN)
        .with_cookies_from(&changed)
        .await
        .assert_ok()
        .assert_see(&user.email);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_password_changed_elsewhere_logs_the_session_out(app: Application) -> laravel::Result<()> {
    let mut user = create_user("taylor@laravel.com").await?;
    let login = log_in(&app).await;

    app.get("/api/user")
        .header("origin", ORIGIN)
        .with_cookies_from(&login)
        .await
        .assert_ok();

    update!(user { password: "laravel" }).await?;

    app.get("/api/user")
        .header("origin", ORIGIN)
        .with_cookies_from(&login)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn logging_out_during_a_frontend_request_ends_the_session(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let login = log_in(&app).await;

    let logout = app
        .get("/api/logout")
        .header("origin", ORIGIN)
        .with_cookies_from(&login)
        .await;
    logout.assert_ok().assert_see("logged out");

    app.get("/api/user")
        .header("origin", ORIGIN)
        .with_cookies_from(&logout)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test]
async fn frontend_session_cookies_are_http_only_and_lax() -> laravel::Result<()> {
    let app = common::configure()
        .with_envs([("SESSION_SAME_SITE", "strict"), ("SESSION_HTTP_ONLY", "false")])
        .create();

    app.scope(async || {
        create_user("taylor@laravel.com").await?;

        let response = app.get("/api/frontend").header("origin", ORIGIN).await;
        response.assert_ok().assert_see("true");

        let cookies: Vec<String> = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect();
        let session = cookies
            .iter()
            .find(|cookie| cookie.contains("_session="))
            .expect("a session cookie");

        assert!(session.contains("HttpOnly"), "{session}");
        assert!(session.contains("SameSite=Lax"), "{session}");

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn the_csrf_cookie_route_sets_the_xsrf_token_cookie(app: Application) -> laravel::Result<()> {
    app.get("/sanctum/csrf-cookie")
        .await
        .assert_status(204)
        .assert_cookie_present("XSRF-TOKEN");

    app.get("/sanctum/csrf-cookie")
        .header("accept", "application/json")
        .await
        .assert_status(204);

    Ok(())
}

#[laravel::test]
async fn the_csrf_cookie_route_follows_the_prefix_and_can_be_disabled() -> laravel::Result<()> {
    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().prefix = "spa".to_owned())
        .create();
    app.get("/spa/csrf-cookie").await.assert_status(204);
    app.get("/sanctum/csrf-cookie").await.assert_status(404);

    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().routes = false)
        .create();
    app.get("/sanctum/csrf-cookie").await.assert_status(404);

    Ok(())
}

#[laravel::test]
async fn the_referer_is_parsed_against_the_configuration() -> laravel::Result<()> {
    let app = common::configure()
        .with_envs([("SANCTUM_STATEFUL_DOMAINS", "test.com,*.test.com")])
        .create();

    for (header, value, stateful) in [
        ("referer", "https://test.com", "true"),
        ("referer", "https://wrong.com", "false"),
        ("referer", "https://test.com.x", "false"),
        ("referer", "https://foobar.test.com/", "true"),
        ("referer", "https://foo.test.com", "true"),
        ("origin", "test.com", "true"),
    ] {
        app.get("/api/frontend")
            .header(header, value)
            .await
            .assert_ok()
            .assert_see(stateful);
    }

    app.get("/api/frontend")
        .header("referer", "")
        .header("origin", "test.com")
        .await
        .assert_see("true");

    app.get("/api/frontend").await.assert_see("false");

    Ok(())
}

#[laravel::test]
async fn the_current_request_host_can_be_stateful() -> laravel::Result<()> {
    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().stateful = Vec::new())
        .create();
    app.get("/api/frontend")
        .header("host", "app-domain.com")
        .header("origin", "app-domain.com")
        .await
        .assert_see("false");

    let app = common::configure()
        .with_config(|config, _| {
            config.section_mut::<SanctumConfig>().stateful = vec![Sanctum::CURRENT_REQUEST_HOST.to_owned()];
        })
        .create();
    app.get("/api/frontend")
        .header("host", "app-domain.com")
        .header("origin", "app-domain.com")
        .await
        .assert_see("true");

    Ok(())
}

#[laravel::test]
async fn the_default_config_contains_the_app_url() -> laravel::Result<()> {
    let app = common::configure()
        .with_envs([("APP_URL", "https://www.example.com")])
        .create();

    app.scope(async || {
        let stateful = laravel::config().section::<SanctumConfig>().stateful.clone();

        assert_eq!(
            stateful,
            [
                "localhost",
                "localhost:3000",
                "127.0.0.1",
                "127.0.0.1:8000",
                "::1",
                "www.example.com"
            ]
        );
        assert_eq!(Sanctum::current_application_url_with_port(), ",www.example.com");
        assert_eq!(Sanctum::current_request_host(), ",__SANCTUM_CURRENT_REQUEST_HOST__");
    })
    .await;

    app.get("/api/frontend")
        .header("referer", "https://www.example.com")
        .await
        .assert_see("true");

    Ok(())
}

/// Decodes a cookie value as the browser's JavaScript client reads it, as `decodeURIComponent` does.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(byte) = value
                .get(index + 1..index + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            decoded.push(byte);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }

    String::from_utf8(decoded).expect("a UTF-8 cookie")
}
