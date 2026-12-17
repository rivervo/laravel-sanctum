# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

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
