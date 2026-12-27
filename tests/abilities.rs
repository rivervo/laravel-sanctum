mod common;

use common::{create_token, create_user, token_for};
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel_sanctum::{HasApiTokens, Sanctum};

#[laravel::test(app = common::create)]
async fn acting_as_when_the_route_is_protected_by_the_guard(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    Sanctum::acting_as(&user, Vec::<String>::new()).await?;

    app.get("/api/user").await.assert_ok().assert_see(&user.email);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn acting_as_when_the_route_is_protected_by_the_ability_middleware(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    Sanctum::acting_as(&user, ["admin", "footest"]).await?;
    app.get("/api/only/scopes").await.assert_successful().assert_see("bar");
    app.get("/api/only/all").await.assert_successful().assert_see("bar");

    Sanctum::acting_as(&user, ["footest"]).await?;
    app.get("/api/only/any-scope")
        .await
        .assert_successful()
        .assert_see("bar");
    app.get("/api/only/any").await.assert_successful().assert_see("bar");
    app.get("/api/only/all").await.assert_status(403);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn acting_as_when_the_route_is_protected_using_abilities(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    Sanctum::acting_as(&user, ["baz"]).await?;
    app.get("/api/abilities/baz").await.assert_ok().assert_see("bar");

    // `acting_as` also gives the test's own copy of the user the token...
    assert!(HasApiTokens::token_can(&user, "baz"));
    assert!(user.token_cant("foo"));

    Sanctum::acting_as(&user, ["foo"]).await?;
    app.get("/api/abilities/baz").await.assert_status(403);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn acting_as_when_the_key_has_any_ability(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    Sanctum::acting_as(&user, ["*"]).await?;

    app.get("/api/abilities/baz").await.assert_ok().assert_see("bar");
    app.get("/api/abilities/all").await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn requests_pass_when_the_token_has_every_ability(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user.create_token("Test").abilities(["admin", "footest"]).await?;

    app.get("/api/abilities/all")
        .token(&token.plain_text_token)
        .await
        .assert_ok()
        .assert_see("bar");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_derived_token_can_sees_the_tokens_abilities(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user.create_token("Test").abilities(["foo"]).await?;

    // The route calls `user.token_can(..)`, which is Laravel's method on a derived user...
    app.get("/api/token")
        .token(&token.plain_text_token)
        .await
        .assert_ok()
        .assert_json_path("can_foo", true)
        .assert_json_path("can_baz", false);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_missing_ability_is_forbidden(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user.create_token("Test").abilities(["admin"]).await?;

    app.get("/api/abilities/all")
        .token(&token.plain_text_token)
        .header("accept", "application/json")
        .await
        .assert_status(403)
        .assert_json_path("message", "Invalid ability provided.");

    app.get("/api/abilities/scopes")
        .token(&token.plain_text_token)
        .header("accept", "application/json")
        .await
        .assert_status(403)
        .assert_json_path("message", "Invalid scope(s) provided.");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn any_ability_lets_the_request_through(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let foo = user.create_token("Test").abilities(["footest"]).await?;
    let none = user.create_token("Test").abilities(["other"]).await?;

    app.get("/api/abilities/any")
        .token(&foo.plain_text_token)
        .await
        .assert_ok()
        .assert_see("bar");
    app.get("/api/abilities/any-scope")
        .token(&foo.plain_text_token)
        .await
        .assert_ok();

    app.get("/api/abilities/any")
        .token(&none.plain_text_token)
        .header("accept", "application/json")
        .await
        .assert_status(403)
        .assert_json_path("message", "Invalid ability provided.");
    app.get("/api/abilities/any-scope")
        .token(&none.plain_text_token)
        .header("accept", "application/json")
        .await
        .assert_status(403)
        .assert_json_path("message", "Invalid scope(s) provided.");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_guest_is_unauthenticated(app: Application) -> laravel::Result<()> {
    for path in [
        "/api/only/all",
        "/api/only/any",
        "/api/only/scopes",
        "/api/only/any-scope",
    ] {
        app.get(path)
            .header("accept", "application/json")
            .await
            .assert_status(401);
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_user_without_a_token_is_unauthenticated(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    // `acting_as` on the request authenticates without the guard, so without a token...
    app.get("/api/only/any")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_without_abilities_cant_do_anything(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = create_token(&user).await?;
    update!(token {
        abilities: None::<String>
    })
    .await?;

    app.get("/api/abilities/any")
        .header("Authorization", "Bearer test")
        .await
        .assert_status(403);

    let mut other = token_for(&user, "other").await?;
    update!(other {
        abilities: Some("[true]".to_owned())
    })
    .await?;
    app.get("/api/abilities/any")
        .header("Authorization", "Bearer other")
        .await
        .assert_status(403);

    Ok(())
}
