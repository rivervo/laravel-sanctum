//! The `sanctum` guard.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use laravel::auth::{Authenticatable, Authenticate, AuthenticateVia, RequestGuard};
use laravel::http::Request;
use laravel::session::Session;
use laravel::time::{Dates, ToSpan};

use crate::abilities::TransientToken;
use crate::config::{self, SanctumConfig};
use crate::events::TokenAuthenticated;
use crate::has_api_tokens::HasApiTokens;
use crate::personal_access_token::PersonalAccessToken;
use crate::sanctum::ActingAs;

/// Reads the access token from a request instead of its `Authorization: Bearer` header.
pub(crate) type RetrieveToken = Arc<dyn Fn(&Request) -> Option<String> + Send + Sync>;

/// Decides whether an access token is valid, given whether Sanctum found it valid.
pub(crate) type AuthenticateToken = Arc<dyn Fn(&PersonalAccessToken, bool) -> bool + Send + Sync>;

/// The callbacks that `Sanctum::getAccessTokenFromRequestUsing` and
/// `Sanctum::authenticateAccessTokensUsing` set in Sanctum, which the service provider registers.
#[derive(Clone, Default)]
pub(crate) struct Callbacks {
    pub(crate) retrieve: Option<RetrieveToken>,
    pub(crate) authenticate: Option<AuthenticateToken>,
}

/// The `sanctum` guard, for the tokenable model `U`: Sanctum's `Guard`, which Laravel runs as a
/// request guard.
///
/// It authenticates a request as the user that one of the configured session guards (the `web`
/// guard) logged in, which gives SPA requests from [stateful domains](crate::EnsureFrontendRequestsAreStateful)
/// a [`TransientToken`] with every ability. Otherwise it authenticates the request by the
/// personal access token in its `Authorization: Bearer` header.
///
/// Register it for your user model with
/// [`SanctumServiceProvider::guard`](crate::SanctumServiceProvider::guard), and protect routes
/// with [`authenticate`](crate::authenticate), Sanctum's `auth:sanctum`:
///
/// ```ignore
/// route.middleware(laravel_sanctum::authenticate::<User>()).group(|route| {
///     route.get("/user", user::show);
/// });
/// ```
pub struct Guard<U> {
    marker: PhantomData<fn() -> U>,
}

impl<U> Guard<U> {
    /// The guard. Call its [`RequestGuard::user`] to authenticate a request on a route without
    /// [`authenticate`], or use [`user`].
    #[must_use]
    pub fn new() -> Self {
        Self { marker: PhantomData }
    }
}

impl<U> Default for Guard<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for Guard<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Guard")
            .field(&std::any::type_name::<U>())
            .finish()
    }
}

impl<U: HasApiTokens + Authenticatable> RequestGuard for Guard<U> {
    type User = U;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<U>> {
        user(request).await
    }
}

/// Fails for a guard name other than `web`, the one session guard Laravel Rust has.
pub(crate) fn check_guard(guard: &str) -> laravel::Result<()> {
    if guard == "web" {
        return Ok(());
    }

    Err(laravel::abort_with(
        500,
        format!(
            "Sanctum's `guard` setting names `{guard}`, but Laravel Rust has a single session guard, `web`: \
             set `SanctumConfig::guard` to `[\"web\"]`, or to `[]` to authenticate by tokens only"
        ),
    ))
}

/// The token in the request: from the retrieval callback if there is one, or else from the
/// `Authorization: Bearer` header when it has a valid format.
fn token_from_request(request: &Request, callbacks: &Callbacks) -> Option<String> {
    if let Some(retrieve) = &callbacks.retrieve {
        return retrieve(request).filter(|token| !token.is_empty());
    }

    request
        .bearer_token()
        .filter(|token| is_valid_bearer_token(token))
        .map(str::to_owned)
}

/// Whether a bearer token has a valid format. The token model's key is an integer, so a token
/// with an ID must have a numeric one and a non-empty token after it.
pub(crate) fn is_valid_bearer_token(token: &str) -> bool {
    if let Some((id, token)) = token.split_once('|') {
        return !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()) && !token.is_empty();
    }

    !token.is_empty()
}

/// Whether the token is still valid: within the configured expiration, before its `expires_at`,
/// and belonging to a tokenable model of the guard's type. The authentication callback has the
/// last word.
fn is_valid_access_token(
    token: &PersonalAccessToken,
    has_tokenable: bool,
    config: &SanctumConfig,
    callbacks: &Callbacks,
) -> bool {
    let within_expiration = match config.expiration.filter(|minutes| *minutes > 0) {
        None => true,
        Some(minutes) => token.created_at.is_some_and(|created_at| {
            let cutoff = laravel::now()
                .timestamp()
                .minus(i64::try_from(minutes).unwrap_or(i64::MAX).minutes());

            created_at > cutoff
        }),
    };

    let is_valid =
        within_expiration && token.expires_at.is_none_or(|expires_at| !expires_at.is_past()) && has_tokenable;

    match &callbacks.authenticate {
        Some(authenticate) => authenticate(token, is_valid),
        None => is_valid,
    }
}

/// The `U` that the `sanctum` guard authenticates the request as, or `None` for a guest:
/// `$request->user('sanctum')`.
///
/// Unlike [`authenticate`], it lets guests through, so a public route can still tell who is
/// asking. It runs the whole guard: the session, then the token's expiration, the
/// authentication callback, the [`TokenAuthenticated`] event, `last_used_at`, and the user's
/// [current access token](HasApiTokens::current_access_token). Each call runs the guard again, so
/// call it once per request, and use `request.user()` on routes that [`authenticate`] protects.
///
/// ```ignore
/// route.get("/posts", async |request: Request| -> laravel::Result<Json<Vec<Post>>> {
///     let user = laravel_sanctum::user::<User>(&request).await?;
///
///     Ok(Json(posts::visible_to(user.as_ref()).await?))
/// });
/// ```
///
/// # Errors
///
/// Fails when the application didn't register [`SanctumServiceProvider`](crate::SanctumServiceProvider),
/// or when a database query fails.
pub async fn user<U: HasApiTokens + Authenticatable>(request: &Request) -> laravel::Result<Option<U>> {
    let acting = laravel::resolve::<ActingAs>().await?;
    if let Some((user, token)) = acting.user::<U>() {
        user.with_access_token(token);
        return Ok(Some(user));
    }

    let config = config::current();

    for guard in &config.guard {
        check_guard(guard)?;

        // Without a session, the session guard has no user...
        if request.extension::<Session>().is_none() {
            continue;
        }

        if let Some(user) = request.user::<U>().await? {
            user.with_access_token(TransientToken);
            return Ok(Some(user));
        }
    }

    let callbacks = laravel::resolve::<Callbacks>().await?;

    let Some(token) = token_from_request(request, &callbacks) else {
        return Ok(None);
    };

    let Some(mut access_token) = PersonalAccessToken::find_token(&token).await? else {
        return Ok(None);
    };

    let tokenable = access_token.tokenable::<U>().await?;

    if !is_valid_access_token(&access_token, tokenable.is_some(), &config, &callbacks) {
        return Ok(None);
    }
    let Some(tokenable) = tokenable else {
        return Ok(None);
    };

    TokenAuthenticated {
        token: access_token.clone(),
    }
    .dispatch()
    .await?;

    if config.last_used_at {
        access_token
            .update()
            .last_used_at(Some(laravel::now().timestamp()))
            .await?;
    }

    tokenable.with_access_token(access_token);

    Ok(Some(tokenable))
}

/// The middleware that lets through only requests that the `sanctum` guard authenticates as a
/// `U`: `auth:sanctum`.
///
/// ```ignore
/// route.get("/user", user::show).middleware(laravel_sanctum::authenticate::<User>());
/// ```
pub fn authenticate<U: HasApiTokens + Authenticatable>() -> AuthenticateVia<Guard<U>> {
    Authenticate::via::<Guard<U>>()
}
