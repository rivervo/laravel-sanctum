//! The `HasApiTokens` trait for the application's tokenable models.

use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context as TaskContext, Poll, Waker};

use laravel::db::{Builder, Values};
use laravel::model::Model;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::abilities::{AccessToken, HasAbilities};
use crate::config;
use crate::personal_access_token::{PersonalAccessToken, encode_abilities, hash};

/// A model that can issue API tokens and be authenticated by them, such as the application's
/// `User`: the `HasApiTokens` trait of Sanctum.
///
/// Implement it for a model with an integer key:
///
/// ```ignore
/// use laravel_sanctum::HasApiTokens;
///
/// impl HasApiTokens for User {}
/// ```
///
/// Sanctum stores the model's morph name (such as `user`) and key in the `tokenable_type` and
/// `tokenable_id` columns of `personal_access_tokens`.
pub trait HasApiTokens: Model<Key = i64> {
    /// The query of the access tokens that belong to the model.
    fn tokens(&self) -> Builder<PersonalAccessToken> {
        PersonalAccessToken::query().filter(
            PersonalAccessToken::tokenable_type.eq(Self::META.morph) & PersonalAccessToken::tokenable_id.eq(key(self)),
        )
    }

    /// Whether the current access token has the given ability.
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
    fn current_access_token(&self) -> Option<AccessToken> {
        let slot = slot()?;
        let current = slot.lock().unwrap_or_else(PoisonError::into_inner).clone()?;

        (current.tokenable_type == Self::META.morph && current.tokenable_id == key(self)).then_some(current.token)
    }

    /// Sets the access token the current request was authenticated with, for this model. The
    /// token lasts as long as the request (or command, or job) does.
    ///
    /// Outside the application, there's nothing to hold the token, so this does nothing.
    fn with_access_token(&self, token: impl Into<AccessToken>) -> &Self {
        if let Some(slot) = slot() {
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Current {
                tokenable_type: Self::META.morph,
                tokenable_id: key(self),
                token: token.into(),
            });
        }

        self
    }
}

/// The key of `model`.
pub(crate) fn key<M: Model<Key = i64>>(model: &M) -> i64 {
    *M::META.key.get(model)
}

/// The current access token, whichever model it belongs to.
pub(crate) fn current_token() -> Option<AccessToken> {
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
    /// Read and update those columns with a model of the application's over the same table, through
    /// [`PersonalAccessToken::find_as`].
    pub fn attributes(mut self, attributes: Values) -> Self {
        self.attributes = Some(attributes);
        self
    }
}

impl<'a, M: HasApiTokens> IntoFuture for PendingToken<'a, M> {
    type Output = laravel::Result<NewAccessToken>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send + 'a>>;

    fn into_future(mut self) -> Self::IntoFuture {
        Box::pin(async move {
            let plain_text_token = self.model.generate_token_string();

            let token = match self.attributes.take() {
                None => {
                    PersonalAccessToken::create()
                        .tokenable_type(M::META.morph)
                        .tokenable_id(key(self.model))
                        .name(self.name)
                        .token(hash(&plain_text_token))
                        .abilities(Some(encode_abilities(&self.abilities)))
                        .expires_at(self.expires_at)
                        .await?
                }
                Some(attributes) => insert_with_attributes(&self, attributes, hash(&plain_text_token)).await?,
            };

            let plain_text_token = format!("{}|{plain_text_token}", token.id);

            Ok(NewAccessToken {
                access_token: token,
                plain_text_token,
            })
        })
    }
}

/// Inserts a token with the application's extra columns, which the model's create builder doesn't
/// know, and loads it.
async fn insert_with_attributes<M: HasApiTokens>(
    pending: &PendingToken<'_, M>,
    attributes: Values,
    token: String,
) -> laravel::Result<PersonalAccessToken> {
    let now = laravel::now().timestamp();
    let values = attributes
        .set("tokenable_type", M::META.morph)
        .set("tokenable_id", key(pending.model))
        .set("name", pending.name.as_str())
        .set("token", token)
        .set("abilities", encode_abilities(&pending.abilities))
        .set("expires_at", pending.expires_at)
        .set("created_at", now)
        .set("updated_at", now);

    let id = laravel::db::table(PersonalAccessToken::META.table)
        .insert_get_id(values, "id")
        .await?;

    PersonalAccessToken::query()
        .find(id)
        .await?
        .ok_or_else(|| laravel::abort_with(500, format!("the new personal access token {id} wasn't found")))
}

/// A newly created token, with the plain-text token to give the client. The plain-text token is
/// only available now: the database holds its hash.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccessToken {
    /// The stored token.
    pub access_token: PersonalAccessToken,
    /// The plain-text token, as `{id}|{token}`.
    pub plain_text_token: String,
}

impl NewAccessToken {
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
#[derive(Debug, Clone)]
struct Current {
    tokenable_type: &'static str,
    tokenable_id: i64,
    token: AccessToken,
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
