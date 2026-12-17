# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

- Requires laravel-rust 0.4, whose `RequestGuard::user` takes `&mut Request`. Applications on laravel-rust 0.3 keep using the previous release.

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
