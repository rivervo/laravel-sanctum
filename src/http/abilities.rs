//! The middleware that check the current access token's abilities.

use laravel::http::{Middleware, Next, Request, Response};

use std::sync::Arc;

use crate::abilities::ErasedToken;
use crate::errors::{MissingAbility, MissingScope, Unauthenticated};
use crate::has_api_tokens::current_token;
use crate::sanctum::ActingAs;

/// Lets a request through only when its access token has every one of the abilities:
/// `CheckAbilities`, the `abilities:..` middleware.
///
/// ```ignore
/// route
///     .get("/orders", orders::index)
///     .middleware((laravel_sanctum::authenticate::<User>(), CheckAbilities::new(["check-status", "place-orders"])));
/// ```
///
/// A request without an authenticated user and token gets the unauthenticated response, and a
/// token missing an ability gets a `403` ([`MissingAbility`]).
#[derive(Debug, Clone)]
pub struct CheckAbilities {
    abilities: Vec<String>,
}

impl CheckAbilities {
    /// The middleware for the given abilities.
    pub fn new<I, S>(abilities: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            abilities: abilities.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for CheckAbilities {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let token = token(&request).await?;

        if let Some(missing) = self.abilities.iter().find(|ability| !token.allows_ability(ability)) {
            return Err(laravel::Error::new(403, MissingAbility::new([missing.as_str()])));
        }

        Ok(next.run(request).await)
    }
}

/// Lets a request through when its access token has at least one of the abilities:
/// `CheckForAnyAbility`, the `ability:..` middleware.
///
/// ```ignore
/// route
///     .get("/orders", orders::index)
///     .middleware((laravel_sanctum::authenticate::<User>(), CheckForAnyAbility::new(["check-status", "place-orders"])));
/// ```
#[derive(Debug, Clone)]
pub struct CheckForAnyAbility {
    abilities: Vec<String>,
}

impl CheckForAnyAbility {
    /// The middleware for the given abilities.
    pub fn new<I, S>(abilities: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            abilities: abilities.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for CheckForAnyAbility {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let token = token(&request).await?;

        if self.abilities.iter().any(|ability| token.allows_ability(ability)) {
            return Ok(next.run(request).await);
        }

        Err(laravel::Error::new(403, MissingAbility::new(self.abilities.clone())))
    }
}

/// [`CheckAbilities`], failing with [`MissingScope`] instead: Sanctum's deprecated `CheckScopes`.
#[derive(Debug, Clone)]
pub struct CheckScopes {
    scopes: Vec<String>,
}

impl CheckScopes {
    /// The middleware for the given scopes.
    pub fn new<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for CheckScopes {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let token = token(&request).await?;

        if let Some(missing) = self.scopes.iter().find(|scope| !token.allows_ability(scope)) {
            return Err(laravel::Error::new(403, MissingScope::new([missing.as_str()])));
        }

        Ok(next.run(request).await)
    }
}

/// [`CheckForAnyAbility`], failing with [`MissingScope`] instead: Sanctum's deprecated
/// `CheckForAnyScope`.
#[derive(Debug, Clone)]
pub struct CheckForAnyScope {
    scopes: Vec<String>,
}

impl CheckForAnyScope {
    /// The middleware for the given scopes.
    pub fn new<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for CheckForAnyScope {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let token = token(&request).await?;

        if self.scopes.iter().any(|scope| token.allows_ability(scope)) {
            return Ok(next.run(request).await);
        }

        Err(laravel::Error::new(403, MissingScope::new(self.scopes.clone())))
    }
}

/// The request's access token. A guest gets Laravel's unauthenticated error, and a user without
/// a token gets [`Unauthenticated`].
async fn token(request: &Request) -> laravel::Result<Arc<dyn ErasedToken>> {
    if let Some(token) = current_token() {
        return Ok(token);
    }

    // `Sanctum::acting_as` authenticates a test's requests without running the guard...
    if let Some(token) = laravel::resolve::<ActingAs>().await?.token() {
        return Ok(token);
    }

    laravel::auth::__authenticated(request).await?;

    Err(laravel::Error::new(401, Unauthenticated))
}
