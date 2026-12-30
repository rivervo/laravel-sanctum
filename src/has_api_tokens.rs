//! The `HasApiTokens` trait for the application's tokenable models.

use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context as TaskContext, Poll, Waker};

use laravel::db::{Builder, Values};
use laravel::model::Model;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::abilities::{AccessToken, ErasedToken, HasAbilities};
use crate::config;
use crate::personal_access_token::{PersonalAccessToken, encode_abilities, hash};
use crate::token_model::{self, AccessTokenModel, TokenKey, key_of};

/// A model that can issue API tokens and be authenticated by them, such as the application's
/// `User`: the `HasApiTokens` trait of Sanctum.
///
/// Implement it naming the model of its tokens: Sanctum's [`PersonalAccessToken`] for a model
/// with an integer key, or the application's own [`AccessTokenModel`], whose tokenable key has
/// the model's key type, as `Sanctum::usePersonalAccessTokenModel` registers it in PHP:
///
/// ```ignore
/// use laravel_sanctum::{HasApiTokens, PersonalAccessToken};
///
/// impl HasApiTokens for User {
///     type Token = PersonalAccessToken;
/// }
/// ```
///
/// Sanctum stores the model's morph name (such as `user`) and key in the `tokenable_type` and
/// `tokenable_id` columns of the token model's table.
pub trait HasApiTokens: Model<Key: TokenKey> {
    /// The model of this model's personal access tokens.
    type Token: AccessTokenModel<TokenableKey = Self::Key>;

    /// The query of the access tokens that belong to the model.
    fn tokens(&self) -> Builder<Self::Token> {
        token_model::tokens_of::<Self::Token>(Self::META.morph, key_of(self))
    }

    /// Whether the current access token has the given ability.
    ///
    /// Call it as `HasApiTokens::token_can(&user, ability)`. Laravel Rust's `Authenticatable`
    /// has a `token_can` too, so `user.token_can(..)` is ambiguous for a type that implements
    /// `Authenticatable` by hand, and is Laravel's method for one that derives it. The two agree
    /// on a user from `request.user()` behind [`authenticate`](crate::authenticate), but
    /// elsewhere Laravel's allows every ability.
    fn token_can(&self, ability: &str) -> bool {
        self.current_access_token().is_some_and(|token| token.can(ability))
    }

    /// Whether the current access token is missing the given ability.
    fn token_cant(&self, ability: &str) -> bool {
        !self.token_can(ability)
    }

    /// Creates a new personal access token for the model. Await it as it is for a token with every
    /// ability (`["*"]`) that doesn't expire, or set its abilities and expiry first:
    ///
    /// ```ignore
    /// let token = user
    ///     .create_token("deploy")
    ///     .abilities(["server:update"])
    ///     .expires_at(laravel::now().timestamp().plus(1.week()))
    ///     .await?;
    ///
    /// token.plain_text_token; // "1|..."
    /// ```
    fn create_token(&self, name: impl Into<String>) -> PendingToken<'_, Self> {
        PendingToken {
            model: self,
            name: name.into(),
            abilities: vec!["*".to_owned()],
            expires_at: None,
            attributes: None,
        }
    }

    /// Generates a random token string: the configured prefix, 40 random letters and digits, and
    /// the CRC32 checksum of those 40 characters in hex.
    fn generate_token_string(&self) -> String {
        let prefix = config::current().token_prefix;
        let entropy = laravel::str::random(40);
        let checksum = crc32fast::hash(entropy.as_bytes());

        format!("{prefix}{entropy}{checksum:08x}")
    }

    /// The access token the current request was authenticated with, if it belongs to this model.
    fn current_access_token(&self) -> Option<AccessToken<Self::Token>> {
        let slot = slot()?;
        let current = slot.lock().unwrap_or_else(PoisonError::into_inner).clone()?;

        if current.tokenable_type != Self::META.morph || current.tokenable_id != key_of(self).to_string() {
            return None;
        }

        let token = current.token.as_any();
        token.downcast_ref::<AccessToken<Self::Token>>().cloned().or_else(|| {
            token
                .downcast_ref::<crate::ActingToken>()
                .cloned()
                .map(AccessToken::Acting)
        })
    }

    /// Sets the access token the current request was authenticated with, for this model. The
    /// token lasts as long as the request (or command, or job) does.
    ///
    /// Outside the application, there's nothing to hold the token, so this does nothing.
    fn with_access_token(&self, token: impl Into<AccessToken<Self::Token>>) -> &Self {
        if let Some(slot) = slot() {
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Current {
                tokenable_type: Self::META.morph,
                tokenable_id: key_of(self).to_string(),
                token: Arc::new(token.into()),
            });
        }

        self
    }
}

/// The current access token, whichever model it belongs to.
pub(crate) fn current_token() -> Option<Arc<dyn ErasedToken>> {
    let slot = slot()?;
    let current = slot.lock().unwrap_or_else(PoisonError::into_inner).clone()?;

    Some(current.token)
}

/// A token being created by [`HasApiTokens::create_token`]. Await it to store the token.
#[must_use = "a token is only created when awaited"]
pub struct PendingToken<'a, M: HasApiTokens> {
    model: &'a M,
    name: String,
    abilities: Vec<String>,
    expires_at: Option<Timestamp>,
    attributes: Option<Values>,
}

impl<M: HasApiTokens> PendingToken<'_, M> {
    /// Sets the token's abilities. The default is `["*"]`, every ability.
    pub fn abilities<I, S>(mut self, abilities: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.abilities = abilities.into_iter().map(Into::into).collect();
        self
    }

    /// Sets when the token expires. The default is never.
    pub fn expires_at(mut self, expires_at: impl Into<Option<Timestamp>>) -> Self {
        self.expires_at = expires_at.into();
        self
    }

    /// Stores `attributes` in columns that the application added to `personal_access_tokens`, in
    /// the same insert, as a custom token model (`Sanctum::usePersonalAccessTokenModel`) receives
    /// them. Sanctum's own columns keep the values Sanctum gives them.
    ///
    /// ```ignore
    /// use laravel::db::values;
    ///
    /// let token = user
    ///     .create_token("phone")
    ///     .attributes(values! { device_name: "Taylor's iPhone", platform: "ios" })
    ///     .await?;
    /// ```
    ///
    /// Read and update those columns through the application's own token model, or, with
    /// Sanctum's model, through [`PersonalAccessToken::find_as`].
    pub fn attributes(mut self, attributes: Values) -> Self {
        self.attributes = Some(attributes);
        self
    }
}

impl<'a, M: HasApiTokens> IntoFuture for PendingToken<'a, M> {
    type Output = laravel::Result<NewAccessToken<M::Token>>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(mut self) -> Self::IntoFuture {
        Box::pin(async move {
            let plain_text_token = self.model.generate_token_string();

            let token_hash = hash(&plain_text_token);
            let attributes = self.attributes.take().unwrap_or_default();
            let token = insert_token(&self, attributes, &token_hash).await?;

            let plain_text_token = format!("{}|{plain_text_token}", key_of(&token));

            Ok(NewAccessToken {
                access_token: token,
                plain_text_token,
            })
        })
    }
}

/// Inserts a token with the application's extra columns, which Sanctum's own columns override,
/// and loads it.
async fn insert_token<M: HasApiTokens>(
    pending: &PendingToken<'_, M>,
    attributes: Values,
    token_hash: &str,
) -> laravel::Result<M::Token> {
    let now = laravel::now().timestamp();
    let values = attributes
        .set("tokenable_type", M::META.morph)
        .set("tokenable_id", key_of(pending.model))
        .set("name", pending.name.as_str())
        .set("token", token_hash)
        .set("abilities", encode_abilities(&pending.abilities))
        .set("expires_at", pending.expires_at)
        .set("created_at", now)
        .set("updated_at", now);

    token_model::insert::<M::Token>(values, token_hash).await
}

/// A newly created token, with the plain-text token to give the client. The plain-text token is
/// only available now: the database holds its hash.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccessToken<T = PersonalAccessToken> {
    /// The stored token.
    pub access_token: T,
    /// The plain-text token, as `{id}|{token}`.
    pub plain_text_token: String,
}

impl<T: Serialize> NewAccessToken<T> {
    /// The token as JSON: `{"accessToken": .., "plainTextToken": ".."}`.
    ///
    /// # Errors
    ///
    /// Fails when the token can't be serialized.
    pub fn to_json(&self) -> laravel::Result<String> {
        Ok(serde_json::to_string(self)?)
    }
}

/// The current access token, with the model it belongs to.
#[derive(Clone)]
struct Current {
    tokenable_type: &'static str,
    tokenable_id: String,
    token: Arc<dyn ErasedToken>,
}

/// The current context's access token, which lives as long as the request, command, or job.
type Slot = Arc<Mutex<Option<Current>>>;

/// The current context's slot for its access token, or `None` outside the application.
fn slot() -> Option<Slot> {
    laravel::context::Context::current()?;

    let mut slot = std::pin::pin!(laravel::context::once(|| async { Slot::default() }));

    // The slot is computed without waiting, so the first poll returns it...
    match slot.as_mut().poll(&mut TaskContext::from_waker(Waker::noop())) {
        Poll::Ready(slot) => Some(slot),
        Poll::Pending => None,
    }
}
