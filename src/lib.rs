//! Laravel Sanctum for Laravel Rust: API tokens and cookie authentication for first-party SPAs.
//!
//! A community port of [Laravel Sanctum](https://github.com/laravel/sanctum) by Rivervo. See the
//! README for installation and usage.

mod abilities;
mod config;
mod console;
mod errors;
pub mod events;
mod guard;
mod has_api_tokens;
pub mod http;
mod personal_access_token;
mod provider;
mod sanctum;
mod token_model;

pub use abilities::{AccessToken, ActingToken, HasAbilities, TransientToken};
pub use config::SanctumConfig;
pub use console::{prune_expired, publish};
pub use errors::{MissingAbility, MissingScope, Unauthenticated};
pub use guard::{Guard, authenticate, user};
pub use has_api_tokens::{HasApiTokens, NewAccessToken, PendingToken};
pub use http::{
    CheckAbilities, CheckForAnyAbility, CheckForAnyScope, CheckScopes, EnsureFrontendRequestsAreStateful, csrf_cookie,
};
pub use personal_access_token::PersonalAccessToken;
pub use provider::SanctumServiceProvider;
pub use sanctum::Sanctum;
pub use token_model::{AccessTokenModel, TokenKey};
