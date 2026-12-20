//! The `Sanctum` helpers, and the user that `Sanctum::acting_as` sets for tests.

use std::any::Any;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::auth::Authenticatable;

use crate::abilities::{AccessToken, ActingToken, ErasedToken};
use crate::has_api_tokens::HasApiTokens;

/// Sanctum's helpers: the `Sanctum` class.
#[derive(Debug, Clone, Copy)]
pub struct Sanctum;

impl Sanctum {
    /// The stateful domain that stands for the host of the current request:
    /// `Sanctum::$currentRequestHostPlaceholder`.
    pub const CURRENT_REQUEST_HOST: &'static str = "__SANCTUM_CURRENT_REQUEST_HOST__";

    /// `,` followed by the host (and explicit port) of the application URL, or an empty string
    /// without one, for building a list of stateful domains.
    pub fn current_application_url_with_port() -> String {
        crate::config::application_url_with_port(&laravel::config().app.url)
    }

    /// `,` followed by [`CURRENT_REQUEST_HOST`](Self::CURRENT_REQUEST_HOST), for building a list
    /// of stateful domains that includes the current request's host.
    pub fn current_request_host() -> String {
        format!(",{}", Self::CURRENT_REQUEST_HOST)
    }

    /// Authenticates later requests in a test as `user`, with a token that has the given
    /// abilities (`["*"]` for every ability, `[]` for none): `Sanctum::actingAs`.
    ///
    /// Routes protected by [`authenticate`](crate::authenticate) (or the guard) then
    /// authenticate as the user without a token, and the ability middleware check the given
    /// abilities. Call it in a test that takes the `Application`:
    ///
    /// ```ignore
    /// #[laravel::test(app = common::create)]
    /// async fn the_task_list_can_be_retrieved(app: Application) -> laravel::Result<()> {
    ///     let user = create_user().await?;
    ///
    ///     Sanctum::acting_as(&user, ["view-tasks"]).await?;
    ///
    ///     app.get("/api/task").await.assert_ok();
    ///
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Fails when the application didn't register [`SanctumServiceProvider`](crate::SanctumServiceProvider).
    pub async fn acting_as<U, I, S>(user: &U, abilities: I) -> laravel::Result<U>
    where
        U: HasApiTokens + Authenticatable,
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let abilities: Vec<String> = abilities.into_iter().map(Into::into).collect();
        let acting = laravel::resolve::<ActingAs>().await?;

        *acting.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(Acting {
            user: Arc::new(user.clone()),
            abilities: abilities.clone(),
        });

        user.with_access_token(ActingToken { abilities });

        Ok(user.clone())
    }
}

/// The user that [`Sanctum::acting_as`] set, which the application holds for its tests.
#[derive(Default)]
pub(crate) struct ActingAs(Mutex<Option<Acting>>);

struct Acting {
    user: Arc<dyn Any + Send + Sync>,
    abilities: Vec<String>,
}

impl ActingAs {
    /// The user of type `U` that a test acts as, with its token.
    pub(crate) fn user<U: HasApiTokens>(&self) -> Option<(U, AccessToken<U::Token>)> {
        let acting = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let acting = acting.as_ref()?;
        let user = acting.user.downcast_ref::<U>()?.clone();
        let token = AccessToken::Acting(ActingToken {
            abilities: acting.abilities.clone(),
        });

        Some((user, token))
    }

    /// The token of the user a test acts as, whatever its type.
    pub(crate) fn token(&self) -> Option<Arc<dyn ErasedToken>> {
        let acting = self.0.lock().unwrap_or_else(PoisonError::into_inner);

        acting.as_ref().map(|acting| {
            Arc::new(ActingToken {
                abilities: acting.abilities.clone(),
            }) as Arc<dyn ErasedToken>
        })
    }
}
