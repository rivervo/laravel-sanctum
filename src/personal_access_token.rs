//! The `PersonalAccessToken` model.

use laravel::model::{Model, model};
use laravel::time::Timestamp;
use serde::Serializer;
use sha2::{Digest, Sha256};

use crate::abilities::HasAbilities;
use crate::token_model::{self, AccessTokenModel};

/// A row of the `personal_access_tokens` table: an API token issued to a tokenable model, such as
/// the application's `User`, with integer keys, as Sanctum creates the table.
///
/// An application whose keys are UUIDs or ULIDs, or that adds columns, declares its own model and
/// implements [`AccessTokenModel`] for it.
///
/// The `token` column holds the SHA-256 hash of the token, never the plain-text token, and the
/// model leaves it out when serialized, as `$hidden` does in Sanctum.
#[model]
pub struct PersonalAccessToken {
    pub id: i64,
    /// The morph name of the model the token belongs to, such as `user`.
    pub tokenable_type: String,
    pub tokenable_id: i64,
    pub name: String,
    /// The SHA-256 hash of the plain-text token, in hex.
    #[serde(skip_serializing)]
    pub token: String,
    /// The token's abilities as a JSON array, such as `["*"]`. Read them with
    /// [`ability_list`](Self::ability_list).
    #[serde(serialize_with = "serialize_abilities")]
    pub abilities: Option<String>,
    pub last_used_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl PersonalAccessToken {
    /// Finds the token matching the given plain-text token: either `{id}|{token}`, as
    /// `create_token` returns it, or a bare token, which is looked up by its hash.
    ///
    /// # Errors
    ///
    /// Fails when the database query fails.
    pub async fn find_token(token: &str) -> laravel::Result<Option<Self>> {
        token_model::find_token(token).await
    }

    /// The token's abilities, decoded from the `abilities` column. A missing or invalid column
    /// has no abilities.
    pub fn ability_list(&self) -> Vec<String> {
        decode_abilities(self.abilities.as_deref())
    }

    /// Loads this token's row as `T`, a model of the application's over the
    /// `personal_access_tokens` table, to read and update the columns the application added to
    /// Sanctum's, as a custom token model (`Sanctum::usePersonalAccessTokenModel`) does:
    ///
    /// ```ignore
    /// #[model(table = "personal_access_tokens")]
    /// pub struct DeviceToken {
    ///     pub id: i64,
    ///     pub platform: String,
    ///     pub created_at: Option<Timestamp>,
    ///     pub updated_at: Option<Timestamp>,
    /// }
    ///
    /// let mut device = token.find_as::<DeviceToken>().await?.expect("the token exists");
    /// device.update().platform("android").await?;
    /// ```
    ///
    /// Returns `None` when the token was deleted.
    ///
    /// # Errors
    ///
    /// Fails when `T` is a model of another table, or when the database query fails.
    pub async fn find_as<T: Model<Key = i64>>(&self) -> laravel::Result<Option<T>> {
        if T::META.table != Self::META.table {
            return Err(laravel::abort_with(
                500,
                format!(
                    "`{}` is a model of the `{}` table, not of `{}`",
                    T::META.name,
                    T::META.table,
                    Self::META.table
                ),
            ));
        }

        laravel::model::__query::<T>().find(self.id).await
    }

    /// Loads the tokenable model this token belongs to.
    ///
    /// Returns `None` when the token belongs to another model type, or when the tokenable row no
    /// longer exists.
    ///
    /// # Errors
    ///
    /// Fails when the database query fails.
    pub async fn tokenable<U: Model<Key = i64>>(&self) -> laravel::Result<Option<U>> {
        token_model::tokenable(self).await
    }
}

impl AccessTokenModel for PersonalAccessToken {
    type TokenableKey = i64;

    fn tokenable_type(&self) -> &str {
        &self.tokenable_type
    }

    fn tokenable_id(&self) -> &i64 {
        &self.tokenable_id
    }

    fn token_hash(&self) -> &str {
        &self.token
    }

    fn abilities_column(&self) -> Option<&str> {
        self.abilities.as_deref()
    }

    fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }

    fn created_at(&self) -> Option<Timestamp> {
        self.created_at
    }

    fn set_last_used_at(&mut self, at: Timestamp) {
        self.last_used_at = Some(at);
    }
}

impl HasAbilities for PersonalAccessToken {
    /// Whether the token has the ability, or the `*` ability.
    fn can(&self, ability: &str) -> bool {
        self.allows(ability)
    }
}

/// The SHA-256 hash of `token`, in hex, as `hash('sha256', $token)` returns it.
pub(crate) fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// The abilities in the `abilities` column.
pub(crate) fn decode_abilities(column: Option<&str>) -> Vec<String> {
    column
        .and_then(|json| serde_json::from_str::<Vec<String>>(json).ok())
        .unwrap_or_default()
}

/// The `abilities` column as JSON, as the `json` cast does in Sanctum.
pub(crate) fn encode_abilities<S: AsRef<str>>(abilities: &[S]) -> String {
    let abilities: Vec<&str> = abilities.iter().map(AsRef::as_ref).collect();

    serde_json::to_string(&abilities).unwrap_or_else(|_| "[]".to_owned())
}

/// Serializes the `abilities` column as the array it holds.
fn serialize_abilities<S: Serializer>(abilities: &Option<String>, serializer: S) -> Result<S::Ok, S::Error> {
    match abilities {
        Some(json) => serializer.collect_seq(decode_abilities(Some(json))),
        None => serializer.serialize_none(),
    }
}
