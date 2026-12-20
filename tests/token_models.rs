mod common;

use common::{Member, MemberToken, create_member, create_user};
use laravel::db::values;
use laravel::str::Uuid;
use laravel::testing::prelude::*;
use laravel_sanctum::{AccessTokenModel, HasApiTokens};

fn tamper(token: &str) -> String {
    let (id, secret) = token.split_once('|').expect("the token has an id");
    let last = if secret.ends_with('0') { '1' } else { '0' };

    format!("{id}|{}{last}", &secret[..secret.len() - 1])
}

#[laravel::test(app = common::create)]
async fn a_custom_token_model_issues_and_authenticates_uuid_tokens(app: Application) -> laravel::Result<()> {
    let member = create_member("active").await?;

    let token = member
        .create_token("phone")
        .abilities(["foo"])
        .attributes(values! { device: "iPhone" })
        .await?;

    let (id, _) = token.plain_text_token.split_once('|').unwrap();
    assert_eq!(id.parse::<Uuid>().unwrap(), token.access_token.id);
    assert_eq!(token.access_token.tokenable_id, member.id);
    assert_eq!(token.access_token.ability_list(), ["foo"]);

    app.get("/api/member")
        .token(&token.plain_text_token)
        .await
        .assert_ok()
        .assert_json_path("id", member.id)
        .assert_json_path("token_id", token.access_token.id)
        .assert_json_path("device", "iPhone")
        .assert_json_path("can_foo", true);

    let stored = MemberToken::query().find(token.access_token.id).await?.unwrap();
    assert!(stored.last_used_at.is_some());
    assert_eq!(member.tokens().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_custom_token_model_refuses_tampered_and_foreign_tokens(app: Application) -> laravel::Result<()> {
    let member_token = create_member("active").await?.create_token("phone").await?;
    let user_token = create_user("taylor@laravel.com").await?.create_token("cli").await?;

    for bearer in [
        tamper(&member_token.plain_text_token),
        user_token.plain_text_token.clone(),
    ] {
        app.get("/api/member").token(&bearer).await.assert_status(401);
    }

    app.get("/api/user")
        .token(&member_token.plain_text_token)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test]
async fn the_authentication_callback_receives_the_tokenable_model() -> laravel::Result<()> {
    let app = common::configure_with(common::provider().authenticate_access_tokens_using::<Member, _>(
        |token: &MemberToken, member, is_valid| {
            assert_eq!(token.name, "phone");
            is_valid && member.is_some_and(|member| member.status == "active")
        },
    ))
    .create();

    app.scope(async || {
        let active = create_member("active").await?.create_token("phone").await?;
        let blocked = create_member("blocked").await?.create_token("phone").await?;

        app.get("/api/member").token(&active.plain_text_token).await.assert_ok();
        app.get("/api/member")
            .token(&blocked.plain_text_token)
            .await
            .assert_status(401);

        Ok(())
    })
    .await
}
