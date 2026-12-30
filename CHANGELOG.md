# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## 0.7.0 — 2026-12-30

- Requires laravel-rust 0.7 (`laravel-rust = "0.7"`), skipping 0.6. Thanks @riseno, #8. Applications on laravel-rust 0.5 keep using 0.6.x. Applications follow the laravel-rust [upgrade guide](https://github.com/laravel/rust-framework/blob/v0.7.0/docs/upgrade.md), through 0.6.
- **Check your `token_can` calls.** laravel-rust 0.6 added its own `token_can` to `Authenticatable`, and `#[derive(Authenticatable)]` adds it to the user type. On a derived user, `user.token_can(..)` now calls Laravel's method, which still compiles. It checks the token's abilities for a user from `request.user()` (or `Authenticated<User>`) on a route behind `laravel_sanctum::authenticate`, but **allows every ability** elsewhere: on a user from `laravel_sanctum::user`, on a user you gave a token with `with_access_token`, and in tests, jobs and commands. It also ignores an `AccessTokenModel` that overrides `allows`. Call `HasApiTokens::token_can(&user, ..)` in those places. On a type that implements `Authenticatable` by hand, `user.token_can(..)` no longer compiles; write the same. `token_cant` is unchanged.
- The `sanctum` guard gives Laravel the token's abilities as the request's `Scopes`, so Laravel's scope checks, such as `RequireScopes`, see them.
- Dependency updates in the lockfile, including tokio 1.55.1, reqwest 0.13.6 and thiserror 2.0.27.

## 0.6.0 — 2026-12-24

- Requires laravel-rust 0.5 (`laravel-rust = "0.5"`). The crate uses none of the APIs 0.5 changed, so its code doesn't change. Thanks @tpharaoh, #7. Applications on laravel-rust 0.4 keep using 0.5.x. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.5.0/docs/upgrade.md).
- Dependency updates in the lockfile, including tokio 1.55.0, libc 0.2.192 and uuid 1.30.0.

## 0.5.0 — 2026-12-22

Thanks @jfatr, #6.

### Added

- Custom token models, as `Sanctum::usePersonalAccessTokenModel`: an application declares its own model over its token table, implements the new `AccessTokenModel` trait for it and names it in `HasApiTokens::Token`. The model chooses its own key type and the tokenable model's (`i64`, `Uuid`, `Ulid`, any key that parses from text), so applications whose users and tokens have UUID keys, as many Laravel apps do, can issue and authenticate tokens. `create_token` gives new rows a key of the model's type, the guard only accepts bearer tokens whose ID parses as that type, and `sanctum:prune-expired` prunes the table of every registered guard's token model.

### Changed

- `HasApiTokens` requires `type Token`. Applications on Sanctum's model add `type Token = PersonalAccessToken;` to their `impl HasApiTokens for User {}`.
- `authenticate_access_tokens_using` is registered per tokenable model, `::<User, _>`, and its callback also receives the model the token belongs to (`None` when it no longer exists): `|token, user, is_valid|`. Rules that depend on the user, such as refusing tokens of deactivated accounts, no longer need a query of their own.
- `AccessToken`, `NewAccessToken` and `TokenAuthenticated` take the token model as a type parameter, defaulting to `PersonalAccessToken`, so code that names them without one is unchanged.
- In tests, the token of `Sanctum::acting_as` is now `AccessToken::Acting` (an `ActingToken` with the abilities the test gave it) instead of a fake `PersonalAccessToken` with ID 0: `current_access_token()` still checks abilities the same way, but `.personal()` returns `None` for it.

## 0.4.1 — 2026-12-17

### Documentation

- `authenticate::<User>()` works with laravel-rust 0.4's `.optional()` and `.or_session()`; the README no longer says optional authentication needs `laravel_sanctum::user`. New README sections "Optional authentication" and "Token or session" show both, and new tests cover them with Sanctum tokens: a public route that sees the user of a valid token, guests and invalid, expired or malformed tokens on it, abilities behind it, and routes that accept a token or a session (including with `SanctumConfig::guard` set to `[]`).
- Known limitation, from laravel-rust: `.or_session()` needs a session on every request, so on API routes it answers `500` to requests without one (mobile apps, servers), even with a valid token. On API routes use `authenticate::<User>()` alone, which already accepts the SPA's session.
- No code changes.

## 0.4.0 — 2026-12-17

### Changed

- Requires laravel-rust 0.4 (`laravel-rust = "0.4"`). Applications on laravel-rust 0.3 keep using 0.3.x. Thanks @MElkmeshi, #5.
- `Guard`'s `RequestGuard::user` takes `&mut Request`, as the trait does in laravel-rust 0.4. Code that calls `Guard::<User>::new().user(&request)` directly passes `&mut request`; `laravel_sanctum::user::<User>(&request)` is unchanged.
- Remember me: stateful (SPA) requests authenticate through Laravel's session guard, which in laravel-rust 0.4 writes the cookie's expiry into the encrypted remember cookie and rejects expired ones. Remember cookies issued before the upgrade have no expiry, so SPA users who chose "remember me" sign in again once their session expires; API tokens are not affected. See the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.4.0/docs/upgrade.md).

## 0.3.0 — 2026-12-09

### Changed

- Requires laravel-rust 0.3 (unified database API without sqlx; migrations take `laravel::db::Transaction`). Applications on laravel-rust 0.2 keep using 0.2.x. Thanks @MElkmeshi, #4.
- A stateful (SPA) request with a missing or mismatched CSRF token now gets `403` with an `X-CSRF-Error: token-mismatch` header instead of `419`, as laravel-rust 0.3's `PreventRequestForgery` answers. SPAs that check for `419` should check the header instead.

## 0.2.0 — 2026-12-04

### Changed

- Requires laravel-rust 0.2 (`laravel::db::migrations!` is now declared at module level). Applications on laravel-rust 0.1 keep using 0.1.x. Thanks @MElkmeshi, #3.

### Added

- `laravel_sanctum::user::<U>(&request)` authenticates a request with the `sanctum` guard on a route without `authenticate::<U>()`, returning `None` for a guest, as `$request->user('sanctum')` does. `Guard::new()` is public. Thanks @MElkmeshi, #1.
- `PendingToken::attributes` stores values for columns the application added to `personal_access_tokens` in the token's insert, and `PersonalAccessToken::find_as::<T>()` loads a token's row as an application model over the same table, to read and update those columns with types. Together they cover what a custom token model (`Sanctum::usePersonalAccessTokenModel`) is used for. Thanks @MElkmeshi, #2.

## 0.1.0 — 2026-12-02

First release.
