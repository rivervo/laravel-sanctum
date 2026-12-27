# Laravel Sanctum for Laravel Rust

`laravel-sanctum` is a port of [Laravel Sanctum](https://github.com/laravel/sanctum) to [Laravel Rust](https://crates.io/crates/laravel-rust). It provides a featherweight authentication system for SPAs (single page applications), mobile applications, and simple, token based APIs: users issue API tokens with abilities, and your first-party SPA authenticates with Laravel's session cookie.

> [!NOTE]
> This is a community port maintained by [Rivervo](https://github.com/rivervo). It is not an official Laravel package. It follows Sanctum **4.5.0**: the same `personal_access_tokens` table, the same token format, the same configuration and environment variables, and the same events, with Rust naming.

- [Installation](#installation)
- [Configuration](#configuration)
- [API token authentication](#api-token-authentication)
    - [Issuing API tokens](#issuing-api-tokens)
    - [Token abilities](#token-abilities)
    - [Extra token columns](#extra-token-columns)
    - [Protecting routes](#protecting-routes)
    - [Optional authentication](#optional-authentication)
    - [Token or session](#token-or-session)
    - [Revoking tokens](#revoking-tokens)
    - [Token expiration](#token-expiration)
- [SPA authentication](#spa-authentication)
- [Mobile application authentication](#mobile-application-authentication)
- [Customization](#customization)
- [Events](#events)
- [Testing](#testing)
- [Differences from Sanctum](#differences-from-sanctum)
- [License](#license)

## Installation

Add the crate to your application:

```shell
cargo add laravel-sanctum
```

Implement `HasApiTokens` for your user model, naming the model of its tokens. Sanctum's `PersonalAccessToken` has integer keys, as Sanctum's migration creates them:

```rust
use laravel_sanctum::{HasApiTokens, PersonalAccessToken};

impl HasApiTokens for User {
    type Token = PersonalAccessToken;
}
```

A user model with another key type, such as a UUID, brings its own token model (see [Custom token models](#custom-token-models)).

Register the service provider in `src/app.rs`, naming the model the `sanctum` guard authenticates. This one line is Sanctum's zero-config guard registration: Laravel Rust packages can't add guards to `with_auth`, but the `sanctum` guard is a request guard, which is a service the provider registers for you. Keep the session guard your application already registers; Sanctum uses it for SPA requests.

```rust
use laravel::Application;
use laravel::model;
use laravel_sanctum::SanctumServiceProvider;

use crate::models::User;

Application::configure()
    .with_providers(|providers| {
        providers.add(SanctumServiceProvider::new().guard::<User>());
    })
    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>();
    })
```

The provider registers Sanctum's migration, which creates the `personal_access_tokens` table with the same columns as Sanctum (`tokenable_type`, `tokenable_id`, `name`, `token`, `abilities`, `last_used_at`, `expires_at`, and the timestamps). Run it with your other migrations:

```shell
laravel migrate
```

To customize the migration, copy it into `database/migrations` (Sanctum's `vendor:publish --tag=sanctum-migrations`) and stop the provider from registering its own:

```shell
laravel sanctum:publish --migrations
```

```rust
providers.add(SanctumServiceProvider::new().guard::<User>().ignore_migrations());
```

## Configuration

Sanctum reads the same environment variables as `config/sanctum.php`:

```ini
SANCTUM_STATEFUL_DOMAINS=localhost,localhost:3000,127.0.0.1,127.0.0.1:8000,::1,app.example.com
SANCTUM_TOKEN_PREFIX=
```

The other options of `config/sanctum.php` are fields of `SanctumConfig`, which you change in `src/app.rs` as you would edit the published config file:

```rust
use laravel_sanctum::SanctumConfig;

Application::configure()
    .with_config(|config, _| {
        let sanctum = config.section_mut::<SanctumConfig>();

        sanctum.expiration = Some(525_600);
        sanctum.guard = vec!["web".to_owned()];
    })
```

| Field | `config/sanctum.php` | Default |
| --- | --- | --- |
| `stateful` | `stateful` (`SANCTUM_STATEFUL_DOMAINS`) | `localhost,localhost:3000,127.0.0.1,127.0.0.1:8000,::1` plus the host of `APP_URL` |
| `guard` | `guard` | `["web"]` |
| `expiration` | `expiration` | `None` |
| `token_prefix` | `token_prefix` (`SANCTUM_TOKEN_PREFIX`) | `""` |
| `routes` | `routes` | `true` |
| `prefix` | `prefix` | `"sanctum"` |
| `last_used_at` | `last_used_at` | `true` |

## API token authentication

### Issuing API tokens

Sanctum allows you to issue API tokens / personal access tokens that may be used to authenticate API requests to your application. When making requests using API tokens, the token should be included in the `Authorization` header as a `Bearer` token.

Issue a token with `create_token`, which returns a `NewAccessToken`. Show the plain-text token to the user immediately: the database only stores its SHA-256 hash.

```rust
use laravel::auth::Authenticated;
use laravel::prelude::*;
use laravel_sanctum::HasApiTokens;

#[laravel::input]
#[validate(authenticated)]
pub struct CreateToken {
    #[validate(required)]
    token_name: String,
}

pub async fn create(user: Authenticated<User>, Valid(form): Valid<CreateToken>) -> laravel::Result<Json<serde_json::Value>> {
    let token = user.create_token(form.token_name).await?;

    Ok(Json(serde_json::json!({ "token": token.plain_text_token })))
}
```

Plain-text tokens look like `{id}|{prefix}{40 random characters}{crc32 checksum}`, exactly as in Sanctum, so tokens are interchangeable with a PHP application sharing the database.

Access all of the user's tokens through the `tokens` query:

```rust
for token in user.tokens().get().await? {
    // ...
}
```

### Token abilities

Sanctum allows you to assign "abilities" to tokens. Abilities serve a similar purpose as OAuth's "scopes". Pass them when creating the token; the default is `["*"]`, every ability:

```rust
let token = user.create_token("token-name").abilities(["server:update"]).await?;
```

When handling a request authenticated by Sanctum, check the token's abilities with `HasApiTokens::token_can` or `token_cant`:

```rust
if HasApiTokens::token_can(&user, "server:update") {
    // ...
}
```

Laravel Rust's `Authenticatable` has a `token_can` method too, hence the full path above. On a type that implements `Authenticatable` by hand, `user.token_can(..)` doesn't compile. On a type that derives it, `user.token_can(..)` is Laravel's method: it checks the token's abilities for a user from `request.user()` (or `Authenticated<User>`) on a route behind `authenticate`, but **allows every ability** elsewhere, such as on a user from `laravel_sanctum::user` or in a test. It also ignores a custom token model's `allows`. `token_cant` is Sanctum's alone.

#### Token ability middleware

`CheckAbilities` lets a request through only if its token has every listed ability (Sanctum's `abilities:..` middleware), and `CheckForAnyAbility` if it has at least one (`ability:..`). Put them after the guard:

```rust
use laravel_sanctum::{CheckAbilities, CheckForAnyAbility, authenticate};

route
    .get("/orders", orders::index)
    .middleware((authenticate::<User>(), CheckAbilities::new(["check-status", "place-orders"])));

route
    .get("/orders/{order}", orders::show)
    .middleware((authenticate::<User>(), CheckForAnyAbility::new(["check-status", "place-orders"])));
```

A missing ability is a `403` (`MissingAbility`, "Invalid ability provided."), and a request without an authenticated token gets the unauthenticated response. The deprecated `CheckScopes` and `CheckForAnyScope` are ported too, failing with `MissingScope`.

#### First-party UI initiated requests

For requests from your first-party SPA authenticated by the session, `token_can` always returns `true`: the user's current token is a `TransientToken`. You may still authorize such requests with [policies](https://github.com/laravel/rust-framework/blob/0.x/docs/authorization.md).

### Custom token models

In Laravel, an application whose tokens have UUID keys or extra columns extends Sanctum's model and registers it with `Sanctum::usePersonalAccessTokenModel`. Here the application declares its own model over the token table, implements `AccessTokenModel` for it, and names it in `HasApiTokens`. The model keeps Sanctum's columns and chooses its key type and the tokenable model's key type (any key that parses from text: `i64`, `Uuid`, `Ulid`):

```rust
use laravel::model::model;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use laravel_sanctum::{AccessTokenModel, HasApiTokens};

#[model(table = "personal_access_tokens")]
pub struct PersonalAccessToken {
    pub id: Uuid,
    pub tokenable_type: String,
    pub tokenable_id: Uuid,
    pub name: String,
    #[serde(skip_serializing)]
    pub token: String,
    pub abilities: Option<String>,
    pub device_name: Option<String>,
    pub last_used_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl AccessTokenModel for PersonalAccessToken {
    type TokenableKey = Uuid;

    fn tokenable_type(&self) -> &str { &self.tokenable_type }
    fn tokenable_id(&self) -> &Uuid { &self.tokenable_id }
    fn token_hash(&self) -> &str { &self.token }
    fn abilities_column(&self) -> Option<&str> { self.abilities.as_deref() }
    fn expires_at(&self) -> Option<Timestamp> { self.expires_at }
    fn created_at(&self) -> Option<Timestamp> { self.created_at }
    fn set_last_used_at(&mut self, at: Timestamp) { self.last_used_at = Some(at); }
}

impl HasApiTokens for User {
    type Token = PersonalAccessToken;
}
```

`create_token` then gives the new row a key of the model's type (a new UUID v7 for `Uuid`, the database's for an integer), the bearer token's ID must parse as that type, and `current_access_token()` returns `AccessToken<PersonalAccessToken>`, so the extra columns read with their types. `sanctum:prune-expired` prunes the table of every registered guard's token model.

### Extra token columns

Store an application's extra columns when creating the token with `attributes`, in the same insert:

```rust
use laravel::db::values;

let token = user
    .create_token("phone")
    .attributes(values! { device_name: "Taylor's iPhone", platform: "ios" })
    .await?;
```

Sanctum's own columns (`token`, `tokenable_type`, `tokenable_id`, `name`, `abilities`, `expires_at` and the timestamps) keep the values Sanctum gives them, whatever `attributes` holds.

Read them through the application's own token model, or, keeping Sanctum's model, define a model of your own over the same table with the columns you need, and load a token's row as that model with `find_as`:

```rust
#[model(table = "personal_access_tokens")]
pub struct DeviceToken {
    pub id: i64,
    pub device_name: Option<String>,
    pub platform: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

if let Some(token) = user.current_access_token().and_then(|token| token.personal().cloned())
    && let Some(mut device) = token.find_as::<DeviceToken>().await?
{
    device.update().platform("android").await?;
}
```

### Protecting routes

To require an authenticated token (or SPA session) on a route, attach `authenticate::<User>()`, Sanctum's `auth:sanctum`:

```rust
use laravel::auth::Authenticated;
use laravel_sanctum::authenticate;

route.middleware(authenticate::<User>()).group(|route| {
    route.get("/user", async |Authenticated(user): Authenticated<User>| Json(user));
});
```

`authenticate::<User>()` is `laravel::auth::Authenticate::via::<laravel_sanctum::Guard<User>>()`. In handlers, `Authenticated<User>`, `Auth<User>`, and `request.user()` return the user, and `user.current_access_token()` returns the token that authenticated the request.

### Optional authentication

A public route may still want to know who is asking, as `$request->user('sanctum')` tells a route without `auth:sanctum` in Laravel. Chain laravel-rust's `.optional()`: a valid token (or the SPA session) authenticates the request, and anyone else gets through as a guest:

```rust
use laravel::http::Request;
use laravel_sanctum::authenticate;

route
    .get("/posts", async |request: Request| -> laravel::Result<Json<Vec<Post>>> {
        let user: Option<User> = request.user().await?;

        Ok(Json(posts::visible_to(user.as_ref()).await?))
    })
    .middleware(authenticate::<User>().optional());
```

The guard runs exactly as without `.optional()`: expiration, `authenticate_access_tokens_using`, the `TokenAuthenticated` event and `last_used_at`. `request.user()` and `Auth<User>` see the user, and `user.current_access_token()` is the token that authenticated the request. An invalid, expired, revoked or malformed token is a guest, not a `401`. Ability middleware after it still needs a token: `CheckAbilities` / `CheckForAnyAbility` answer `401` to a guest and `403` to a token without the ability.

Where you can't add middleware, `laravel_sanctum::user::<User>(&request)` runs the same guard from a handler and returns `None` for a guest. It doesn't set the request's user, and each call runs the guard again, so call it once per request. `Guard::<User>::new()` is public too, for code that takes a `RequestGuard`.

### Token or session

On API routes `authenticate::<User>()` alone already accepts either a token or the SPA's session cookie (see [SPA authentication](#spa-authentication)), as long as `SanctumConfig::guard` is `["web"]` (the default). On `web` routes, which always have a session, `.or_session()` makes the same explicit, and is what lets the session in when `guard` is `[]` (tokens only):

```rust
use laravel_sanctum::authenticate;

routing.web(|route| {
    route.get("/account", account).middleware(authenticate::<User>().or_session());
});
```

A token wins when both are present; with neither, the route answers as `Authenticate` does (`401`, or a redirect to the login page), unless `.optional()` is chained too.

Don't chain `.or_session()` on API routes: laravel-rust's `.or_session()` needs a session on every request, and API requests from outside the SPA (mobile apps, servers) have none, so they get a `500` even with a valid token. Use `authenticate::<User>()` there.

### Revoking tokens

```rust
use laravel_sanctum::{HasApiTokens, PersonalAccessToken};

// Revoke all tokens...
user.tokens().delete().await?;

// Revoke the token that was used to authenticate the current request...
if let Some(token) = user.current_access_token() {
    token.delete().await?;
}

// Revoke a specific token...
user.tokens().filter(PersonalAccessToken::id.eq(token_id)).delete().await?;
```

### Token expiration

By default, Sanctum tokens never expire. Set `SanctumConfig::expiration` to a number of minutes to expire every token that long after it was created, or give individual tokens an expiry:

```rust
use laravel::time::{Dates, ToSpan};

let token = user
    .create_token("token-name")
    .expires_at(laravel::now().timestamp().plus(1.week()))
    .await?;
```

Prune expired tokens with the `sanctum:prune-expired` command, for example from your [schedule](https://github.com/laravel/rust-framework/blob/0.x/docs/scheduling.md). It deletes tokens that expired more than `--hours` (default 24) ago:

```rust
schedule.command("sanctum:prune-expired --hours=24").daily();
```

## SPA authentication

Sanctum also provides a simple method of authenticating SPAs that need to communicate with a Laravel powered API, using Laravel's cookie based session authentication with its CSRF protection.

### First-party domains

List the domains your SPA makes requests from in `SANCTUM_STATEFUL_DOMAINS` (with ports, such as `localhost:3000`). By default, it lists the usual local addresses and the host of `APP_URL`. `Sanctum::current_request_host()` adds a placeholder that matches the current request's host.

### Sanctum middleware

Add `EnsureFrontendRequestsAreStateful` to the start of your `api` middleware group, as `$middleware->statefulApi()` does:

```rust
providers.add(SanctumServiceProvider::new().guard::<User>().stateful_api());
```

or, equivalently:

```rust
use laravel_sanctum::EnsureFrontendRequestsAreStateful;

Application::configure()
    .with_middleware(|middleware, _| {
        middleware.api(|api| {
            api.prepend(EnsureFrontendRequestsAreStateful::new());
        });
    })
```

Requests whose `Referer` (or `Origin`) is a stateful domain then run `EncryptCookies`, `StartSession`, and `PreventRequestForgery`, as `web` routes do, and the `sanctum` guard authenticates them by the session. Every request's session cookie is made `HttpOnly` and `SameSite=Lax`. To use differently configured middleware (Sanctum's `sanctum.middleware` option), pass them to `.encrypt_cookies(..)` and `.validate_csrf_token(..)`.

A stateful request with a missing or mismatched CSRF token gets `403 Forbidden` with an `X-CSRF-Error: token-mismatch` header (Laravel Rust's `TokenMismatch`), not PHP Laravel's `419`. An SPA that refreshes its token on an expired session should check that header rather than the status `419`.

### CORS and cookies

Allow your SPA's origin in `src/config/cors.rs` with `credentials: true`, and configure your HTTP client to send credentials (Axios: `axios.defaults.withCredentials = true; axios.defaults.withXSRFToken = true;`). If your SPA is on a subdomain, set `SESSION_DOMAIN=.example.com`.

### Logging in

First make a request to `/sanctum/csrf-cookie` to initialize CSRF protection. It responds with `204` and sets the `XSRF-TOKEN` cookie, which Axios sends back in the `X-XSRF-TOKEN` header:

```js
axios.get('/sanctum/csrf-cookie').then(response => {
    // Login...
});
```

Then post to your application's login route, which logs the user into the session guard as usual (see the framework's [authentication guide](https://github.com/laravel/rust-framework/blob/0.x/docs/authentication.md)). Link to the CSRF route with `route!(laravel_sanctum::csrf_cookie)`; change its prefix with `SanctumConfig::prefix` or turn it off with `SanctumConfig::routes`.

### Protecting routes

Protect your API routes with `authenticate::<User>()`, exactly as for tokens. The guard first checks the session, then the bearer token.

## Mobile application authentication

Mobile applications use API tokens. Issue one from a route that checks the user's credentials and receives the device name:

```rust
use laravel::hash::Password;
use laravel::prelude::*;
use laravel::validation::invalid;
use laravel_sanctum::HasApiTokens;

#[laravel::input]
#[validate(anyone)]
pub struct TokenRequest {
    #[validate(required, email)]
    email: String,
    #[validate(required)]
    password: Password,
    #[validate(required)]
    device_name: String,
}

pub async fn token(Valid(form): Valid<TokenRequest>) -> laravel::Result<String> {
    let Some(user) = User::query().filter(User::email.eq(&form.email)).first().await? else {
        invalid!(email => "The provided credentials are incorrect.");
    };

    if !laravel::hash::check(&form.password, &user.password).await {
        invalid!(email => "The provided credentials are incorrect.");
    }

    Ok(user.create_token(form.device_name).await?.plain_text_token)
}
```

The app sends the token in the `Authorization: Bearer` header; protect routes and revoke tokens as above.

## Customization

```rust
SanctumServiceProvider::new()
    .guard::<User>()
    // Sanctum::getAccessTokenFromRequestUsing
    .get_access_token_from_request_using(|request| request.header("x-auth-token").map(str::to_owned))
    // Sanctum::authenticateAccessTokensUsing, for the tokens of `User`, which also receives the user
    .authenticate_access_tokens_using::<User, _>(|token, user, is_valid| {
        is_valid && token.name != "revoked" && user.is_some_and(User::is_active)
    })
```

## Events

Each time a personal access token authenticates a request, Sanctum dispatches `laravel_sanctum::events::TokenAuthenticated<T>`, which carries the token of the user's token model `T` (Sanctum's `PersonalAccessToken` when omitted):

```rust
use laravel::event::{Event, listener};
use laravel_sanctum::events::TokenAuthenticated;

#[listener]
pub async fn log_token_use(event: Event<TokenAuthenticated>) {
    tracing::info!(token = event.token.id, "token used");
}
```

## Testing

`Sanctum::acting_as` authenticates the rest of a test's requests as a user, with a token that has the given abilities (`["*"]` for all):

```rust
use laravel::testing::prelude::*;
use laravel_sanctum::Sanctum;

#[laravel::test]
async fn task_list_can_be_retrieved(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    Sanctum::acting_as(&user, ["view-tasks"]).await?;

    app.get("/api/task").await.assert_ok();

    Ok(())
}
```

Run this crate's own tests with `cargo test` (SQLite, in memory).

## Differences from Sanctum

- **Guard registration.** The `sanctum` guard is `laravel_sanctum::Guard<User>`, a request guard registered with `SanctumServiceProvider::new().guard::<User>()` and used with `authenticate::<User>()`, instead of a driver in `auth.guards`. Its type names the model it authenticates: a token whose `tokenable_type` is another model doesn't authenticate on it, as if `auth.guards.sanctum.provider` were set. Register `.guard::<Team>()` too for another tokenable model.
- **`sanctum.guard`.** Laravel Rust has a single session guard, so the list accepts only `web` (or nothing, for tokens only). Other names stop the application at boot.
- **`tokenable_type`** stores the model's morph name (`user`), not a PHP class name (`App\Models\User`). Use `#[model(morph = "App\\Models\\User")]` to share a database with a PHP application.
- **Tokenable keys** are integers (`morphs`), as in Sanctum's migration. UUID / ULID keys aren't supported.
- **Current access token.** A Rust model can't hold extra state, so `with_access_token` keeps the token for the current request (or command, or job), tied to the model's type and key. Any copy of the same user sees it; queued jobs don't.
- **`create_token`** is a builder: `.abilities(..)` and `.expires_at(..)` replace the optional arguments.
- **`AccessToken`** is an enum of `PersonalAccessToken` and `TransientToken`; `PersonalAccessToken::ability_list()` decodes the `abilities` column, which stays a JSON text column. A token whose `abilities` is `NULL` has no abilities (PHP throws).
- **Middleware parameters** are typed: `CheckAbilities::new(["a", "b"])` instead of `abilities:a,b`.
- **`AuthenticateSession`** isn't a separate middleware: Laravel Rust's session guard already logs out sessions whose password hash changed, on every request.
- **`EnsureFrontendRequestsAreStateful`** runs Sanctum's middleware one by one, each only for frontend requests, instead of a nested pipeline. The `sanctum.middleware` option takes middleware values (`encrypt_cookies`, `validate_csrf_token`), not class names.
- **`Sanctum::acting_as`** is async, applies to the `sanctum` guard only (no `$guard` argument), and returns the user.
- **`Sanctum::usePersonalAccessTokenModel`** is chosen per tokenable model at compile time, with `HasApiTokens::Token`, instead of globally at runtime (see [Custom token models](#custom-token-models)).
- **`Sanctum::authenticateAccessTokensUsing`** is registered per tokenable model and also receives the model the token belongs to.
- **`last_used_at`** updates don't preserve the connection's "modified records" state, which Laravel Rust doesn't have.
- **`sanctum:prune-expired`** shows a spinner per step instead of Laravel's task lines; its messages are the same.
- **CSRF token mismatches** on stateful requests are `403` with `X-CSRF-Error: token-mismatch`, as everywhere in Laravel Rust (since 0.3), instead of `419`.
- **Bearer tokens** come from the framework's `bearer_token()`, which also accepts a lowercase `bearer` scheme.

## License

Laravel Sanctum for Laravel Rust is open-sourced software licensed under the [MIT license](LICENSE.md). Laravel Sanctum is © Taylor Otwell.
