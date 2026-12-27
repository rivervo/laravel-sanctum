mod common;

use common::{create_team, create_token, create_user, sha256};
use laravel::testing::prelude::*;
use laravel::time::{Dates, ToSpan};
use laravel_sanctum::{HasAbilities, HasApiTokens, PersonalAccessToken, TransientToken};
use serde_json::json;

#[laravel::test(app = common::create)]
async fn tokens_can_be_created(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let user = create_user("taylor@laravel.com").await?;
    let time = laravel::now().timestamp().plus(1.hour());

    let new_token = user.create_token("test").abilities(["foo"]).expires_at(time).await?;
    let (id, token) = new_token.plain_text_token.split_once('|').unwrap();

    assert_eq!(new_token.access_token.token, sha256(token));
    assert_eq!(new_token.access_token.id.to_string(), id);
    assert_eq!(new_token.access_token.expires_at, Some(time));
    assert_eq!(new_token.access_token.tokenable_type, "user");
    assert_eq!(new_token.access_token.tokenable_id, user.id);
    assert_eq!(new_token.access_token.ability_list(), ["foo"]);

    // The token is stored, and found by its plain-text token...
    let found = PersonalAccessToken::find_token(&new_token.plain_text_token)
        .await?
        .unwrap();
    assert_eq!(found.id, new_token.access_token.id);
    assert_eq!(found.abilities.as_deref(), Some(r#"["foo"]"#));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_have_every_ability_and_no_expiry_by_default(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    let token = user.create_token("test").await?;

    assert_eq!(token.access_token.ability_list(), ["*"]);
    assert_eq!(token.access_token.expires_at, None);
    assert_eq!(token.access_token.name, "test");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn new_tokens_serialize_like_sanctum(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user.create_token("test").abilities(["foo"]).await?;

    let json: serde_json::Value = serde_json::from_str(&token.to_json()?)?;

    assert_eq!(json["plainTextToken"], json!(token.plain_text_token));
    assert_eq!(json["accessToken"]["abilities"], json!(["foo"]));
    assert_eq!(json["accessToken"]["name"], json!("test"));
    // The hash is hidden...
    assert!(json["accessToken"].get("token").is_none());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_check_token_abilities(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    assert!(!HasApiTokens::token_can(&user, "foo"));

    user.with_access_token(TransientToken);

    assert!(HasApiTokens::token_can(&user, "foo"));
    assert!(user.current_access_token().unwrap().is_transient());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn check_token_cant_ability(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let new_token = user.create_token("test").abilities(["foo"]).await?;

    user.with_access_token(new_token.access_token);

    assert!(user.token_cant("bar"));
    assert!(!user.token_cant("foo"));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_current_access_token_belongs_to_its_model(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let other = create_user("abigail@laravel.com").await?;
    let team = create_team("Laravel").await?;
    let new_token = user.create_token("test").await?;

    user.with_access_token(new_token.access_token.clone());

    assert_eq!(
        user.current_access_token()
            .and_then(|token| token.into_personal())
            .map(|token| token.id),
        Some(new_token.access_token.id)
    );
    assert!(other.current_access_token().is_none());
    // A team with the same key isn't the user...
    assert_eq!(team.id, user.id);
    assert!(team.current_access_token().is_none());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn token_checksum_is_valid(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let new_token = user.create_token("test").abilities(["foo"]).await?;

    let (_, token) = new_token.plain_text_token.split_once('|').unwrap();
    let entropy = &token[..token.len() - 8];

    assert_eq!(entropy.len(), 40);
    assert_eq!(format!("{:08x}", crc32(entropy)), &token[token.len() - 8..]);

    Ok(())
}

#[laravel::test]
async fn tokens_have_the_configured_prefix() -> laravel::Result<()> {
    let app = common::configure()
        .with_envs([("SANCTUM_TOKEN_PREFIX", "laravel_")])
        .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let new_token = user.create_token("test").await?;

        let (_, token) = new_token.plain_text_token.split_once('|').unwrap();
        let token = token.strip_prefix("laravel_").expect("the prefix");
        let entropy = &token[..token.len() - 8];

        assert_eq!(format!("{:08x}", crc32(entropy)), &token[token.len() - 8..]);

        // The prefixed token still authenticates...
        app.get("/api/user")
            .token(&new_token.plain_text_token)
            .await
            .assert_ok();

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn tokens_lists_only_the_models_tokens(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let other = create_user("abigail@laravel.com").await?;
    let team = create_team("Laravel").await?;

    user.create_token("one").await?;
    user.create_token("two").await?;
    other.create_token("three").await?;
    team.create_token("four").await?;

    let names: Vec<String> = user.tokens().get().await?.into_iter().map(|token| token.name).collect();
    assert_eq!(names, ["one", "two"]);
    assert_eq!(team.tokens().count().await?, 1);

    let token = user.tokens().first().await?.unwrap();
    assert_eq!(
        token.tokenable::<common::User>().await?.map(|owner| owner.id),
        Some(user.id)
    );
    assert!(token.tokenable::<common::Team>().await?.is_none());

    user.tokens().delete().await?;
    assert_eq!(user.tokens().count().await?, 0);
    assert_eq!(other.tokens().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_can_determine_what_they_can_and_cant_do(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = create_token(&user).await?;

    token.abilities = Some("[]".to_owned());
    assert!(!token.can("foo"));

    token.abilities = Some(r#"["foo"]"#.to_owned());
    assert!(token.can("foo"));
    assert!(!token.can("bar"));
    assert!(token.cant("bar"));
    assert!(!token.cant("foo"));

    token.abilities = Some(r#"["foo","*"]"#.to_owned());
    assert!(token.can("foo"));
    assert!(token.can("bar"));

    // Abilities are compared strictly...
    token.abilities = Some("[true]".to_owned());
    assert!(!token.can("foo"));
    assert!(!token.can("*"));

    Ok(())
}

#[test]
fn transient_tokens_can_do_anything() {
    assert!(TransientToken.can("foo"));
    assert!(!TransientToken.cant("foo"));
}

#[laravel::test(app = common::create)]
async fn find_token_needs_the_right_secret(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = create_token(&user).await?;

    assert_eq!(
        PersonalAccessToken::find_token("test").await?.map(|found| found.id),
        Some(token.id)
    );
    assert_eq!(
        PersonalAccessToken::find_token(&format!("{}|test", token.id))
            .await?
            .map(|found| found.id),
        Some(token.id)
    );
    assert!(
        PersonalAccessToken::find_token(&format!("{}|wrong", token.id))
            .await?
            .is_none()
    );
    assert!(PersonalAccessToken::find_token("wrong").await?.is_none());
    assert!(PersonalAccessToken::find_token("abc|test").await?.is_none());

    Ok(())
}

/// CRC-32 (IEEE), as PHP's `hash('crc32b', ..)` computes it.
fn crc32(value: &str) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for byte in value.bytes() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
