//! Tokens and their abilities: the `HasAbilities` contract, `TransientToken`, and the
//! `AccessToken` a request was authenticated with.

use serde::{Serialize, Serializer};

use std::any::Any;

use crate::personal_access_token::PersonalAccessToken;
use crate::token_model::{self, AccessTokenModel};

/// Something that has abilities, such as a token: the `HasAbilities` contract of Sanctum.
pub trait HasAbilities {
    /// Whether it has the given ability.
    fn can(&self, ability: &str) -> bool;

    /// Whether it is missing the given ability.
    fn cant(&self, ability: &str) -> bool {
        !self.can(ability)
    }
}

/// The token of a user whom a first-party session authenticated rather than an API token. It
/// has every ability, so `token_can` passes for SPA requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransientToken;

/// Serializes as an empty object, as `json_encode` does a `TransientToken`.
impl Serialize for TransientToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer
            .serialize_map(Some(0))
            .and_then(serde::ser::SerializeMap::end)
    }
}

impl HasAbilities for TransientToken {
    fn can(&self, _ability: &str) -> bool {
        true
    }

    fn cant(&self, _ability: &str) -> bool {
        false
    }
}

/// The token a request was authenticated with, which
/// [`current_access_token`](crate::HasApiTokens::current_access_token) returns: a personal access
/// token of the model `T` for a bearer token, a [`TransientToken`] for a session, or an
/// [`ActingToken`] for a test that acts as a user.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum AccessToken<T = PersonalAccessToken> {
    /// A personal access token from the token model's table.
    Personal(Box<T>),
    /// The token of a user that a first-party session authenticated.
    Transient(TransientToken),
    /// The token of a user that [`Sanctum::acting_as`](crate::Sanctum::acting_as) set in a test.
    Acting(ActingToken),
}

impl<T: AccessTokenModel> AccessToken<T> {
    /// The personal access token, unless the session authenticated the request.
    pub fn personal(&self) -> Option<&T> {
        match self {
            Self::Personal(token) => Some(token),
            Self::Transient(_) | Self::Acting(_) => None,
        }
    }

    /// The personal access token, unless the session authenticated the request.
    pub fn into_personal(self) -> Option<T> {
        match self {
            Self::Personal(token) => Some(*token),
            Self::Transient(_) | Self::Acting(_) => None,
        }
    }

    /// Whether the session authenticated the request.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Transient(_))
    }

    /// Deletes the personal access token, as `$request->user()->currentAccessToken()->delete()`
    /// does, such as to log out an API client. A transient or acting token has no row, so this
    /// does nothing for one and returns `false`.
    ///
    /// # Errors
    ///
    /// Fails when the database query fails.
    pub async fn delete(self) -> laravel::Result<bool> {
        match self {
            Self::Personal(token) => {
                token_model::delete(&*token).await?;
                Ok(true)
            }
            Self::Transient(_) | Self::Acting(_) => Ok(false),
        }
    }
}

impl<T: AccessTokenModel> HasAbilities for AccessToken<T> {
    fn can(&self, ability: &str) -> bool {
        match self {
            Self::Personal(token) => token.allows(ability),
            Self::Transient(token) => token.can(ability),
            Self::Acting(token) => token.can(ability),
        }
    }
}

impl<T: AccessTokenModel> From<T> for AccessToken<T> {
    fn from(token: T) -> Self {
        Self::Personal(Box::new(token))
    }
}

impl<T> From<TransientToken> for AccessToken<T> {
    fn from(token: TransientToken) -> Self {
        Self::Transient(token)
    }
}

impl<T> From<ActingToken> for AccessToken<T> {
    fn from(token: ActingToken) -> Self {
        Self::Acting(token)
    }
}

/// The token of a user that [`Sanctum::acting_as`](crate::Sanctum::acting_as) set in a test: it
/// isn't stored, and has the abilities the test gave it, as `Sanctum::actingAs` mocks one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ActingToken {
    /// The abilities the test gave the token.
    pub abilities: Vec<String>,
}

impl HasAbilities for ActingToken {
    fn can(&self, ability: &str) -> bool {
        self.abilities
            .iter()
            .any(|candidate| candidate == "*" || candidate == ability)
    }
}

/// An [`AccessToken`] of any token model, as the request keeps it: the ability middleware read it
/// without knowing the model, and [`HasApiTokens`](crate::HasApiTokens) gets its own type back.
pub(crate) trait ErasedToken: Any + Send + Sync {
    fn allows_ability(&self, ability: &str) -> bool;

    fn as_any(&self) -> &dyn Any;
}

impl<T: AccessTokenModel> ErasedToken for AccessToken<T> {
    fn allows_ability(&self, ability: &str) -> bool {
        HasAbilities::can(self, ability)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl ErasedToken for ActingToken {
    fn allows_ability(&self, ability: &str) -> bool {
        HasAbilities::can(self, ability)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
