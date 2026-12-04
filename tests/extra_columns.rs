mod common;

use common::{DeviceToken, User, create_user, sha256};
use laravel::db::values;
use laravel::testing::prelude::*;
use laravel_sanctum::{HasApiTokens, PersonalAccessToken};

#[laravel::test(app = common::create)]
async fn tokens_can_be_created_with_extra_columns(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    let token = user
        .create_token("phone")
        .abilities(["foo"])
        .attributes(values! { device_name: "Taylor's iPhone", platform: "ios" })
        .await?;

    assert_eq!(token.access_token.name, "phone");
    assert_eq!(token.access_token.tokenable_type, "user");
    assert_eq!(token.access_token.tokenable_id, user.id);
    assert_eq!(token.access_token.ability_list(), ["foo"]);
    assert!(token.access_token.created_at.is_some());

    let device = token.access_token.find_as::<DeviceToken>().await?.unwrap();
    assert_eq!(device.id, token.access_token.id);
    assert_eq!(device.device_name.as_deref(), Some("Taylor's iPhone"));
    assert_eq!(device.platform, "ios");

    app.get("/api/token")
        .token(&token.plain_text_token)
        .await
        .assert_ok()
        .assert_json_path("token_id", token.access_token.id)
        .assert_json_path("can_foo", true);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn extra_columns_do_not_replace_sanctums_columns(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    let token = user
        .create_token("phone")
        .attributes(values! {
            token: "not-a-hash",
            tokenable_type: "team",
            tokenable_id: user.id + 1,
            name: "other",
            abilities: r#"["admin"]"#,
            platform: "android",
        })
        .await?;

    let (_, plain) = token.plain_text_token.split_once('|').unwrap();
    let stored = PersonalAccessToken::find_token(&token.plain_text_token).await?.unwrap();

    assert_eq!(stored.token, sha256(plain));
    assert_eq!(stored.tokenable_type, "user");
    assert_eq!(stored.tokenable_id, user.id);
    assert_eq!(stored.name, "phone");
    assert_eq!(stored.ability_list(), ["*"]);
    assert_eq!(stored.find_as::<DeviceToken>().await?.unwrap().platform, "android");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_without_extra_columns_get_the_tables_defaults(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    let token = user.create_token("phone").await?;

    let device = token.access_token.find_as::<DeviceToken>().await?.unwrap();
    assert_eq!(device.device_name, None);
    assert_eq!(device.platform, "unknown");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn extra_columns_can_be_updated_through_the_applications_model(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user
        .create_token("phone")
        .attributes(values! { platform: "ios" })
        .await?;

    let mut device = token.access_token.find_as::<DeviceToken>().await?.unwrap();
    device
        .update()
        .platform("android")
        .device_name(Some("Pixel".to_owned()))
        .await?;

    let device = token.access_token.find_as::<DeviceToken>().await?.unwrap();
    assert_eq!(device.platform, "android");
    assert_eq!(device.device_name.as_deref(), Some("Pixel"));

    let stored = token.access_token.fresh().await?.unwrap();
    assert_eq!(stored.token, token.access_token.token);
    assert_eq!(stored.name, "phone");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_can_only_be_found_as_models_of_their_table(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user.create_token("phone").await?;

    let error = token
        .access_token
        .find_as::<User>()
        .await
        .expect_err("users aren't tokens")
        .to_string();

    assert!(error.contains("personal_access_tokens"), "{error}");

    Ok(())
}
