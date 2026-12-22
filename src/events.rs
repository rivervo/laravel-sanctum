//! The events Sanctum dispatches.

use laravel::event::Event;

use crate::personal_access_token::PersonalAccessToken;

/// A personal access token of the model `T` authenticated a request.
#[derive(Debug, Clone, Event)]
pub struct TokenAuthenticated<T = PersonalAccessToken> {
    /// The token that authenticated the request.
    pub token: T,
}
