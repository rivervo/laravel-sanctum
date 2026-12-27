#![allow(dead_code)]

use laravel::auth::{Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::Request;
use laravel::model::{self, create, model};
use laravel::prelude::*;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use laravel_sanctum::{
    AccessTokenModel, CheckAbilities, CheckForAnyAbility, CheckForAnyScope, CheckScopes,
    EnsureFrontendRequestsAreStateful, HasApiTokens, PersonalAccessToken, SanctumServiceProvider, authenticate,
};
use serde_json::json;

laravel::db::migrations!(pub(crate) fn test_migrations = "tests/database/migrations");

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl HasApiTokens for User {
    type Token = PersonalAccessToken;
}

#[model]
pub struct Team {
    pub id: i64,
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Authenticatable for Team {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl HasApiTokens for Team {
    type Token = PersonalAccessToken;
}

/// The application's view of `personal_access_tokens`, with the columns it adds to Sanctum's, as a
/// custom token model (`Sanctum::usePersonalAccessTokenModel`) has them in Laravel.
#[model(table = "personal_access_tokens")]
pub struct DeviceToken {
    pub id: i64,
    pub name: String,
    pub device_name: Option<String>,
    pub platform: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

/// A tokenable model with UUID keys, whose tokens live in the application's own `member_tokens`
/// table with UUID keys and an extra column, as a custom token model has them in Laravel.
#[model]
pub struct Member {
    pub id: Uuid,
    pub email: String,
    pub status: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Authenticatable for Member {
    type Id = Uuid;

    fn auth_id(&self) -> Uuid {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl HasApiTokens for Member {
    type Token = MemberToken;
}

#[model]
pub struct MemberToken {
    pub id: Uuid,
    pub tokenable_type: String,
    pub tokenable_id: Uuid,
    pub name: String,
    #[serde(skip_serializing)]
    pub token: String,
    pub abilities: Option<String>,
    pub device: Option<String>,
    pub last_used_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl AccessTokenModel for MemberToken {
    type TokenableKey = Uuid;

    fn tokenable_type(&self) -> &str {
        &self.tokenable_type
    }

    fn tokenable_id(&self) -> &Uuid {
        &self.tokenable_id
    }

    fn token_hash(&self) -> &str {
        &self.token
    }

    fn abilities_column(&self) -> Option<&str> {
        self.abilities.as_deref()
    }

    fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }

    fn created_at(&self) -> Option<Timestamp> {
        self.created_at
    }

    fn set_last_used_at(&mut self, at: Timestamp) {
        self.last_used_at = Some(at);
    }
}

/// The authenticated member, with its current token's row.
pub async fn member(request: Request) -> laravel::Result<Json<serde_json::Value>> {
    let member: Member = request.user().await?.expect("an authenticated member");
    let token = member.current_access_token().and_then(|token| token.into_personal());

    Ok(Json(json!({
        "id": member.id,
        "token_id": token.as_ref().map(|token| token.id),
        "device": token.and_then(|token| token.device),
        "can_foo": HasApiTokens::token_can(&member, "foo"),
    })))
}

/// `GET /api/user` and friends: the authenticated user's email, like the PHP tests' routes.
pub async fn email(request: Request) -> laravel::Result<String> {
    let user: Option<User> = request.user().await?;
    let Some(user) = user else {
        laravel::abort!(401);
    };

    Ok(user.email)
}

/// The authenticated user, with its current token's abilities.
pub async fn token_abilities(request: Request) -> laravel::Result<Json<serde_json::Value>> {
    let user: User = request.user().await?.expect("an authenticated user");
    let token = user.current_access_token();

    Ok(Json(json!({
        "id": user.id,
        "token_id": token.as_ref().and_then(|token| token.personal().map(|token| token.id)),
        "transient": token.as_ref().is_some_and(|token| token.is_transient()),
        "last_used_at": token.as_ref().and_then(|token| token.personal().and_then(|token| token.last_used_at)),
        "can_foo": user.token_can("foo"),
        "can_baz": user.token_can("baz"),
    })))
}

/// The user the `sanctum` guard finds on a route without its middleware, with its current token's
/// abilities, or `null` for a guest.
pub async fn optional_user(request: Request) -> laravel::Result<Json<serde_json::Value>> {
    let user: Option<User> = laravel_sanctum::user(&request).await?;

    Ok(Json(json!({
        "email": user.as_ref().map(|user| user.email.clone()),
        "can_foo": user.as_ref().is_some_and(|user| HasApiTokens::token_can(user, "foo")),
        "can_bar": user.as_ref().is_some_and(|user| HasApiTokens::token_can(user, "bar")),
    })))
}

pub async fn bar() -> &'static str {
    "bar"
}

/// `bar` when the token can `baz`, as the PHP acting-as tests' route answers.
pub async fn baz(request: Request) -> laravel::Result<&'static str> {
    let user: User = request.user().await?.expect("an authenticated user");

    if user.token_can("baz") {
        return Ok("bar");
    }

    laravel::abort!(403);
}

pub fn provider() -> SanctumServiceProvider {
    SanctumServiceProvider::new()
        .guard::<User>()
        .guard::<Team>()
        .guard::<Member>()
        .stateful_api()
}

pub fn configure() -> ApplicationBuilder {
    configure_with(provider())
}

pub fn configure_with(provider: SanctumServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DATABASE_URL", "sqlite::memory:"), ("APP_URL", "http://localhost")])
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.middleware(authenticate::<User>()).group(|route| {
                    route.get("/user", email);
                    route.post("/user", email);
                    route.get("/token", token_abilities);
                    route.post("/password", change_password);
                    route.get("/logout", logout);
                });

                route
                    .get("/team", async |request: Request| -> laravel::Result<String> {
                        let team: Team = request.user().await?.expect("an authenticated team");
                        Ok(team.name)
                    })
                    .middleware(authenticate::<Team>());

                route.get("/member", member).middleware(authenticate::<Member>());

                route
                    .prefix("/abilities")
                    .middleware(authenticate::<User>())
                    .group(|route| {
                        route
                            .get("/all", bar)
                            .middleware(CheckAbilities::new(["admin", "footest"]));
                        route
                            .get("/any", bar)
                            .middleware(CheckForAnyAbility::new(["admin", "footest"]));
                        route
                            .get("/scopes", bar)
                            .middleware(CheckScopes::new(["admin", "footest"]));
                        route
                            .get("/any-scope", bar)
                            .middleware(CheckForAnyScope::new(["admin", "footest"]));
                        route.get("/baz", baz);
                    });

                // The ability middleware alone, as `Sanctum::actingAs` tests use them...
                route.prefix("/only").group(|route| {
                    route
                        .get("/all", bar)
                        .middleware(CheckAbilities::new(["admin", "footest"]));
                    route
                        .get("/any", bar)
                        .middleware(CheckForAnyAbility::new(["admin", "footest"]));
                    route
                        .get("/scopes", bar)
                        .middleware(CheckScopes::new(["admin", "footest"]));
                    route
                        .get("/any-scope", bar)
                        .middleware(CheckForAnyScope::new(["admin", "footest"]));
                });

                route.get("/optional", optional_user);

                route.get("/frontend", async |request: Request| {
                    EnsureFrontendRequestsAreStateful::from_frontend(&request).to_string()
                });
            });

            routing.web(|route| {
                route.get("/web/user", email).middleware(laravel::auth::Authenticate);
                route.post(
                    "/web/login",
                    async |auth: laravel::auth::Auth<User>| -> laravel::Result<&'static str> {
                        let user = User::query().first().await?.expect("a user");
                        auth.login(&user).await?;
                        Ok("logged in")
                    },
                );
            });
        })
        .with_migrations(test_migrations())
        .refresh_database()
}

pub fn create() -> Application {
    configure().create()
}

/// Changes the user's password, keeping the current session logged in, as the PHP test's
/// `/sanctum/api/password` route does.
pub async fn change_password(auth: laravel::auth::Auth<User>) -> laravel::Result<String> {
    auth.update_password(&laravel::hash::Password::from("laravel")).await?;

    Ok(auth.user().await?.expect("an authenticated user").email)
}

/// Logs the session's user out.
pub async fn logout(auth: laravel::auth::Auth<User>) -> laravel::Result<&'static str> {
    auth.logout().await?;

    Ok("logged out")
}

pub async fn create_user(email: &str) -> laravel::Result<User> {
    create!(User {
        name: "Taylor Otwell",
        email: email,
        password: "password",
    })
    .await
}

pub async fn create_team(name: &str) -> laravel::Result<Team> {
    create!(Team { name: name }).await
}

pub async fn create_member(status: &str) -> laravel::Result<Member> {
    create!(Member {
        email: "member@laravel.com",
        status: status,
    })
    .await
}

/// A token for `user` whose plain-text token is `test`, as Sanctum's test factory creates one.
pub async fn create_token(user: &User) -> laravel::Result<PersonalAccessToken> {
    token_for(user, "test").await
}

pub async fn token_for(user: &User, plain: &str) -> laravel::Result<PersonalAccessToken> {
    PersonalAccessToken::create()
        .tokenable_type("user")
        .tokenable_id(user.id)
        .name("Test")
        .token(sha256(plain))
        .abilities(Some(r#"["*"]"#.to_owned()))
        .await
}

pub fn sha256(value: &str) -> String {
    use sha2::Digest;

    hex::encode(sha2::Sha256::digest(value.as_bytes()))
}
