mod common;

use common::{User, create_team, create_token, create_user};
use laravel::event;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::time::{Dates, ToSpan};
use laravel_sanctum::events::TokenAuthenticated;
use laravel_sanctum::{PersonalAccessToken, SanctumConfig};

#[laravel::test(app = common::create)]
async fn authentication_is_attempted_with_token_if_no_session_present(app: Application) -> laravel::Result<()> {
    app.get("/api/user")
        .header("Authorization", "Bearer test")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test]
async fn authentication_with_token_fails_if_expired() -> laravel::Result<()> {
    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().expiration = Some(1))
        .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let mut token = create_token(&user).await?;
        update!(token {
            created_at: Some(laravel::now().timestamp().minus(60.minutes()))
        })
        .await?;

        app.get("/api/user")
            .header("Authorization", "Bearer test")
            .await
            .assert_status(401);

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn authentication_with_token_fails_if_expires_at_has_passed(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = create_token(&user).await?;
    update!(token {
        expires_at: Some(laravel::now().timestamp().minus(60.minutes()))
    })
    .await?;

    app.get("/api/user")
        .header("Authorization", "Bearer test")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn authentication_with_token_succeeds_if_expires_at_not_passed(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = create_token(&user).await?;
    update!(token {
        expires_at: Some(laravel::now().timestamp().plus(60.minutes()))
    })
    .await?;

    let response = app.get("/api/token").header("Authorization", "Bearer test").await;

    response
        .assert_ok()
        .assert_json_path("id", user.id)
        .assert_json_path("token_id", token.id)
        .assert_json_path("transient", false);
    assert!(!response.json()["last_used_at"].is_null());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn authentication_is_successful_with_token_if_no_session_present(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = create_token(&user).await?;
    let events = event::fake().only::<TokenAuthenticated>();

    app.get("/api/user")
        .header("Authorization", "Bearer test")
        .await
        .assert_ok()
        .assert_see(&user.email);

    events.assert_dispatched_where::<TokenAuthenticated>(|event| event.token.id == token.id);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn plain_text_tokens_with_their_id_authenticate(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = {
        use laravel_sanctum::HasApiTokens;
        user.create_token("Test").await?
    };

    app.get("/api/user")
        .token(&token.plain_text_token)
        .await
        .assert_ok()
        .assert_see(&user.email);

    // The right ID with the wrong token...
    app.get("/api/user")
        .token(format!("{}|wrong", token.access_token.id))
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn authentication_with_token_fails_if_the_tokenable_is_another_model(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    create_token(&user).await?;
    let events = event::fake().only::<TokenAuthenticated>();

    // The guard for teams doesn't authenticate a user's token...
    app.get("/api/team")
        .header("Authorization", "Bearer test")
        .await
        .assert_status(401);

    events.assert_not_dispatched::<TokenAuthenticated>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn other_tokenable_models_have_guards_of_their_own(app: Application) -> laravel::Result<()> {
    let team = create_team("Laravel").await?;
    {
        use laravel_sanctum::HasApiTokens;
        let token = team.create_token("Team token").await?;

        app.get("/api/team")
            .token(&token.plain_text_token)
            .await
            .assert_ok()
            .assert_see("Laravel");

        app.get("/api/user")
            .token(&token.plain_text_token)
            .await
            .assert_status(401);
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn authentication_with_token_fails_if_token_has_invalid_format(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = create_token(&user).await?;
    update!(token {
        expires_at: Some(laravel::now().timestamp().minus(60.minutes()))
    })
    .await?;

    for invalid in [
        "",
        "|",
        "test",
        "|test",
        "1ABC|test",
        "1ABC|",
        "1,2|test",
        "Bearer",
        "Bearer |test",
        "Bearer 1,2|test",
        "Bearer 1ABC|test",
        "Bearer 1ABC|",
    ] {
        app.get("/api/user")
            .header("Authorization", invalid)
            .await
            .assert_status(401);
    }

    Ok(())
}

#[laravel::test]
async fn authentication_fails_if_callback_returns_false() -> laravel::Result<()> {
    let app = common::configure_with(common::provider().authenticate_access_tokens_using::<User, _>(
        |token: &PersonalAccessToken, _user, is_valid| {
            assert_eq!(token.name, "Test");
            assert!(is_valid);
            false
        },
    ))
    .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        create_token(&user).await?;

        app.get("/api/user")
            .header("Authorization", "Bearer test")
            .await
            .assert_status(401);

        Ok(())
    })
    .await
}

#[laravel::test]
async fn authentication_is_successful_with_token_in_custom_header() -> laravel::Result<()> {
    let app = common::configure_with(
        common::provider()
            .get_access_token_from_request_using(|request| request.header("x-auth-token").map(str::to_owned)),
    )
    .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let token = create_token(&user).await?;

        app.get("/api/token")
            .header("X-Auth-Token", "test")
            .await
            .assert_ok()
            .assert_json_path("token_id", token.id);

        // The `Authorization` header is ignored with a custom header...
        app.get("/api/user")
            .header("Authorization", "Bearer test")
            .await
            .assert_status(401);

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn authentication_fails_with_token_in_custom_header_when_using_default_authorization_header(
    app: Application,
) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    create_token(&user).await?;

    app.get("/api/user")
        .header("X-Auth-Token", "test")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test]
async fn last_used_at_is_not_tracked_when_disabled() -> laravel::Result<()> {
    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().last_used_at = false)
        .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let token = create_token(&user).await?;

        app.get("/api/token")
            .header("Authorization", "Bearer test")
            .await
            .assert_ok()
            .assert_json_path("token_id", token.id)
            .assert_json_path("last_used_at", serde_json::Value::Null);

        assert!(token.fresh().await?.unwrap().last_used_at.is_none());

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn last_used_at_is_tracked_when_enabled(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = create_token(&user).await?;

    app.get("/api/token")
        .header("Authorization", "Bearer test")
        .await
        .assert_ok()
        .assert_json_path("token_id", token.id);

    let used = token.fresh().await?.unwrap().last_used_at.expect("last_used_at is set");
    assert!(!used.is_future());

    Ok(())
}

#[laravel::test]
async fn guards_other_than_the_session_guard_stop_the_application_from_booting() {
    let error = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().guard = vec!["admin".to_owned()])
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("names `admin`"), "{error}");
}

#[laravel::test]
async fn without_guards_sessions_are_ignored() -> laravel::Result<()> {
    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().guard = Vec::new())
        .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let login = app.post("/web/login").await;
        login.assert_ok();

        app.get("/api/user")
            .header("origin", "http://localhost")
            .with_cookies_from(&login)
            .await
            .assert_status(401);

        create_token(&user).await?;
        app.get("/api/user")
            .header("origin", "http://localhost")
            .header("Authorization", "Bearer test")
            .with_cookies_from(&login)
            .await
            .assert_ok();

        Ok(())
    })
    .await
}
