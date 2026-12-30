//! `authenticate::<User>()` with laravel-rust's `.optional()` and `.or_session()`.

mod common;

use common::{create_token, create_user};
use laravel::auth::Auth;
use laravel::event;
use laravel::foundation::ApplicationBuilder;
use laravel::model::{self, update};
use laravel::testing::prelude::*;
use laravel_sanctum::events::TokenAuthenticated;
use laravel_sanctum::{CheckAbilities, CheckForAnyAbility, HasApiTokens, SanctumConfig, authenticate};

/// What the handler sees: the user from `request.user()`, the same user from `Auth<User>`, and
/// the abilities of the token that authenticated the request.
async fn whoami(auth: Auth<common::User>, request: Request) -> laravel::Result<Json<serde_json::Value>> {
    let user: Option<common::User> = request.user().await?;
    let from_auth = auth.user().await?;
    let token = user.as_ref().and_then(HasApiTokens::current_access_token);

    Ok(Json(json!({
        "email": user.as_ref().map(|user| user.email.clone()),
        "auth_email": from_auth.as_ref().map(|user| user.email.clone()),
        "token_id": token.as_ref().and_then(|token| token.personal().map(|token| token.id)),
        "transient": token.as_ref().is_some_and(|token| token.is_transient()),
        "can_foo": user.as_ref().is_some_and(|user| HasApiTokens::token_can(user, "foo")),
        "can_bar": user.as_ref().is_some_and(|user| HasApiTokens::token_can(user, "bar")),
    })))
}

fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DATABASE_URL", "sqlite::memory:"), ("APP_URL", "http://localhost")])
        .with_providers(|providers| {
            providers.add(common::provider());
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<common::User>>();
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .get("/maybe", whoami)
                    .middleware(authenticate::<common::User>().optional());
                route
                    .get("/maybe/foo", whoami)
                    .middleware(authenticate::<common::User>().optional())
                    .middleware(CheckAbilities::new(["foo"]));
                route
                    .get("/maybe/any", whoami)
                    .middleware(authenticate::<common::User>().optional())
                    .middleware(CheckForAnyAbility::new(["foo", "bar"]));
                route
                    .get("/either", whoami)
                    .middleware(authenticate::<common::User>().or_session());
            });

            routing.web(|route| {
                route
                    .get("/web/either", whoami)
                    .middleware(authenticate::<common::User>().or_session());
                route
                    .get("/web/either-or-guest", whoami)
                    .middleware(authenticate::<common::User>().or_session().optional());
                route.post(
                    "/web/login",
                    async |auth: Auth<common::User>| -> laravel::Result<&'static str> {
                        let user = common::User::query().first().await?.expect("a user");
                        auth.login(&user).await?;
                        Ok("logged in")
                    },
                );
            });
        })
        .with_migrations(common::test_migrations())
        .refresh_database()
}

fn create() -> Application {
    configure().create()
}

/// Sanctum authenticating by tokens only (`SanctumConfig::guard` empty), so the session is reached
/// only through `.or_session()`.
fn tokens_only() -> Application {
    configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().guard = Vec::new())
        .create()
}

// --- .optional() --------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn optional_routes_let_guests_through(app: Application) -> laravel::Result<()> {
    app.get("/api/maybe")
        .await
        .assert_ok()
        .assert_json_path("email", serde_json::Value::Null)
        .assert_json_path("auth_email", serde_json::Value::Null);

    Ok(())
}

#[laravel::test(app = create)]
async fn optional_routes_see_the_user_of_a_valid_token(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user.create_token("Test").abilities(["foo"]).await?;
    let events = event::fake().only::<TokenAuthenticated>();

    app.get("/api/maybe")
        .token(&token.plain_text_token)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email)
        .assert_json_path("auth_email", &user.email)
        .assert_json_path("token_id", token.access_token.id)
        .assert_json_path("transient", false)
        .assert_json_path("can_foo", true)
        .assert_json_path("can_bar", false);

    events.assert_dispatched_times::<TokenAuthenticated>(1);
    assert!(token.access_token.fresh().await?.unwrap().last_used_at.is_some());

    Ok(())
}

#[laravel::test(app = create)]
async fn optional_routes_treat_invalid_tokens_as_guests(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    create_token(&user).await?;
    let events = event::fake().only::<TokenAuthenticated>();

    for invalid in [
        "Bearer wrong",
        "Bearer 1|wrong",
        "Bearer 99|test",
        "Bearer 1ABC|test",
        "Bearer",
    ] {
        app.get("/api/maybe")
            .header("Authorization", invalid)
            .await
            .assert_ok()
            .assert_json_path("email", serde_json::Value::Null)
            .assert_json_path("auth_email", serde_json::Value::Null);
    }

    events.assert_not_dispatched::<TokenAuthenticated>();

    Ok(())
}

#[laravel::test(app = create)]
async fn optional_routes_treat_expired_tokens_as_guests(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = create_token(&user).await?;
    update!(token {
        expires_at: Some(laravel::now().timestamp().minus(1.minute()))
    })
    .await?;

    app.get("/api/maybe")
        .header("Authorization", "Bearer test")
        .await
        .assert_ok()
        .assert_json_path("email", serde_json::Value::Null);

    assert!(token.fresh().await?.unwrap().last_used_at.is_none());

    Ok(())
}

#[laravel::test]
async fn optional_routes_treat_tokens_past_the_configured_expiration_as_guests() -> laravel::Result<()> {
    let app = configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().expiration = Some(1))
        .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let mut token = create_token(&user).await?;
        update!(token {
            created_at: Some(laravel::now().timestamp().minus(60.minutes()))
        })
        .await?;

        app.get("/api/maybe")
            .header("Authorization", "Bearer test")
            .await
            .assert_ok()
            .assert_json_path("email", serde_json::Value::Null);

        Ok(())
    })
    .await
}

#[laravel::test(app = create)]
async fn optional_routes_see_the_spa_session(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let login = app.post("/web/login").await;
    login.assert_ok();

    app.get("/api/maybe")
        .header("origin", "http://localhost")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email)
        .assert_json_path("transient", true);

    Ok(())
}

#[laravel::test(app = create)]
async fn abilities_on_optional_routes_still_need_a_token(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let foo = user.create_token("foo").abilities(["foo"]).await?;
    let bar = user.create_token("bar").abilities(["bar"]).await?;

    // A guest, or an invalid token, gets Sanctum's 401...
    app.get("/api/maybe/foo").json(json!({})).await.assert_status(401);
    app.get("/api/maybe/foo")
        .header("Authorization", "Bearer 1|wrong")
        .await
        .assert_status(401);

    // ...a token without the ability gets 403, and one with it gets through.
    app.get("/api/maybe/foo")
        .token(&bar.plain_text_token)
        .await
        .assert_status(403);
    app.get("/api/maybe/foo")
        .token(&foo.plain_text_token)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email);
    app.get("/api/maybe/any")
        .token(&bar.plain_text_token)
        .await
        .assert_ok()
        .assert_json_path("can_bar", true);

    Ok(())
}

// --- .or_session() ------------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn or_session_routes_accept_a_token(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user.create_token("Test").abilities(["foo"]).await?;

    app.get("/web/either")
        .token(&token.plain_text_token)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email)
        .assert_json_path("auth_email", &user.email)
        .assert_json_path("token_id", token.access_token.id)
        .assert_json_path("can_foo", true);

    Ok(())
}

#[laravel::test(app = create)]
async fn or_session_routes_accept_a_session(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let login = app.post("/web/login").await;
    login.assert_ok();

    app.get("/web/either")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email)
        .assert_json_path("transient", true);

    Ok(())
}

#[laravel::test(app = create)]
async fn or_session_routes_reject_guests_and_invalid_or_expired_tokens(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = create_token(&user).await?;

    app.get("/web/either").json(json!({})).await.assert_status(401);
    app.get("/web/either")
        .header("Authorization", "Bearer 1|wrong")
        .json(json!({}))
        .await
        .assert_status(401);

    update!(token {
        expires_at: Some(laravel::now().timestamp().minus(1.minute()))
    })
    .await?;
    app.get("/web/either")
        .header("Authorization", "Bearer test")
        .json(json!({}))
        .await
        .assert_status(401);

    // ...but `.optional()` lets them through as guests.
    app.get("/web/either-or-guest")
        .header("Authorization", "Bearer test")
        .await
        .assert_ok()
        .assert_json_path("email", serde_json::Value::Null);

    Ok(())
}

#[laravel::test(app = tokens_only)]
async fn or_session_adds_the_session_when_sanctum_checks_tokens_only(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = create_token(&user).await?;
    let login = app.post("/web/login").await;
    login.assert_ok();

    // The session reaches the route only through `.or_session()`...
    app.get("/web/either")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email)
        .assert_json_path("token_id", serde_json::Value::Null);
    app.get("/api/maybe")
        .header("origin", "http://localhost")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("email", serde_json::Value::Null);

    // ...and a token still wins.
    app.get("/web/either")
        .header("Authorization", "Bearer test")
        .await
        .assert_ok()
        .assert_json_path("token_id", token.id);

    Ok(())
}

#[laravel::test(app = create)]
async fn or_session_needs_a_session_on_api_routes(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    create_token(&user).await?;
    let login = app.post("/web/login").await;
    login.assert_ok();

    // A request from the SPA has a session through `EnsureFrontendRequestsAreStateful`...
    app.get("/api/either")
        .header("origin", "http://localhost")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email);

    // ...but a request from elsewhere has none, and `.or_session()` refuses it, even with a valid
    // token: `authenticate::<User>()` alone already accepts the SPA session on API routes.
    app.get("/api/either")
        .header("Authorization", "Bearer test")
        .await
        .assert_status(500);

    Ok(())
}
