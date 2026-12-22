//! The contract of a personal access token model, which lets an application bring its own:
//! Sanctum's `Sanctum::usePersonalAccessTokenModel`.

use std::fmt;
use std::str::FromStr;

use laravel::db::{Builder, Values, col};
use laravel::model::{KeySource, Model, ModelKey};
use laravel::time::Timestamp;
use serde::Serialize;
use subtle::ConstantTimeEq;

use crate::personal_access_token::{decode_abilities, hash};

/// A model key that a bearer token can carry as text, such as `i64`, `Uuid` or `Ulid`.
pub trait TokenKey: ModelKey + FromStr {}

impl<K: ModelKey + FromStr> TokenKey for K {}

/// A model of personal access tokens: Sanctum's `PersonalAccessToken`, or an application's own,
/// as `Sanctum::usePersonalAccessTokenModel` registers it in PHP.
///
/// The model keeps Sanctum's columns (`tokenable_type`, `tokenable_id`, `name`, `token`,
/// `abilities`, `last_used_at`, `expires_at` and the timestamps), and chooses the type of its own
/// key and of the tokenable model's key. An application whose models use UUIDs declares:
///
/// ```ignore
/// use laravel::model::model;
/// use laravel::str::Uuid;
/// use laravel::time::Timestamp;
/// use laravel_sanctum::AccessTokenModel;
///
/// #[model(table = "personal_access_tokens")]
/// pub struct PersonalAccessToken {
///     pub id: Uuid,
///     pub tokenable_type: String,
///     pub tokenable_id: Uuid,
///     pub name: String,
///     #[serde(skip_serializing)]
///     pub token: String,
///     pub abilities: Option<String>,
///     pub last_used_at: Option<Timestamp>,
///     pub expires_at: Option<Timestamp>,
///     pub created_at: Option<Timestamp>,
///     pub updated_at: Option<Timestamp>,
/// }
///
/// impl AccessTokenModel for PersonalAccessToken {
///     type TokenableKey = Uuid;
///
///     fn tokenable_type(&self) -> &str { &self.tokenable_type }
///     fn tokenable_id(&self) -> &Uuid { &self.tokenable_id }
///     fn token_hash(&self) -> &str { &self.token }
///     fn abilities_column(&self) -> Option<&str> { self.abilities.as_deref() }
///     fn expires_at(&self) -> Option<Timestamp> { self.expires_at }
///     fn created_at(&self) -> Option<Timestamp> { self.created_at }
///     fn set_last_used_at(&mut self, at: Timestamp) { self.last_used_at = Some(at); }
/// }
/// ```
///
/// and names it in its tokenable model with [`HasApiTokens::Token`](crate::HasApiTokens::Token).
pub trait AccessTokenModel: Model<Key: TokenKey> + fmt::Debug + Serialize {
    /// The key type of the models the tokens belong to.
    type TokenableKey: TokenKey;

    /// The morph name of the model the token belongs to.
    fn tokenable_type(&self) -> &str;

    /// The key of the model the token belongs to.
    fn tokenable_id(&self) -> &Self::TokenableKey;

    /// The SHA-256 hash of the plain-text token, in hex.
    fn token_hash(&self) -> &str;

    /// The `abilities` column: a JSON array, such as `["*"]`.
    fn abilities_column(&self) -> Option<&str>;

    /// When the token expires, if it does.
    fn expires_at(&self) -> Option<Timestamp>;

    /// When the token was created.
    fn created_at(&self) -> Option<Timestamp>;

    /// Sets the `last_used_at` field once the guard has written it to the database.
    fn set_last_used_at(&mut self, at: Timestamp);

    /// The token's abilities, decoded from the `abilities` column. A missing or invalid column
    /// has no abilities.
    fn ability_list(&self) -> Vec<String> {
        decode_abilities(self.abilities_column())
    }

    /// Whether the token has the ability, or the `*` ability.
    fn allows(&self, ability: &str) -> bool {
        self.ability_list()
            .iter()
            .any(|candidate| candidate == "*" || candidate == ability)
    }
}

/// The key of `model`.
pub(crate) fn key_of<M: Model>(model: &M) -> M::Key {
    M::META.key.get(model).clone()
}

/// The condition matching the row whose key is `key`.
pub(crate) fn by_key<T: Model>(key: T::Key) -> laravel::db::Condition {
    col(T::META.key.name()).eq(key)
}

/// Finds the token matching the given plain-text token: either `{id}|{token}`, as
/// `create_token` returns it, or a bare token, which is looked up by its hash.
///
/// # Errors
///
/// Fails when the database query fails.
pub(crate) async fn find_token<T: AccessTokenModel>(token: &str) -> laravel::Result<Option<T>> {
    let Some((id, token)) = token.split_once('|') else {
        return laravel::model::__query::<T>()
            .filter(col("token").eq(hash(token)))
            .first()
            .await;
    };

    // An ID that isn't a key of the token model can't match a row...
    let Ok(id) = id.parse::<T::Key>() else {
        return Ok(None);
    };

    let Some(instance) = laravel::model::__query::<T>().filter(by_key::<T>(id)).first().await? else {
        return Ok(None);
    };

    let matches: bool = instance.token_hash().as_bytes().ct_eq(hash(token).as_bytes()).into();

    Ok(matches.then_some(instance))
}

/// Whether `id`, the part of a `{id}|{token}` bearer token before the `|`, is a key of `T`.
pub(crate) fn is_key_of<T: AccessTokenModel>(id: &str) -> bool {
    id.parse::<T::Key>().is_ok()
}

/// Loads the tokenable model `token` belongs to. Returns `None` when the token belongs to another
/// model type, or when the tokenable row no longer exists.
///
/// # Errors
///
/// Fails when the database query fails.
pub(crate) async fn tokenable<T, U>(token: &T) -> laravel::Result<Option<U>>
where
    T: AccessTokenModel,
    U: Model<Key = T::TokenableKey>,
{
    if token.tokenable_type() != U::META.morph {
        return Ok(None);
    }

    laravel::model::__query::<U>()
        .filter(by_key::<U>(token.tokenable_id().clone()))
        .first()
        .await
}

/// The query of the tokens of type `T` that belong to the tokenable model `U` with key `key`.
pub(crate) fn tokens_of<T: AccessTokenModel>(tokenable_type: &'static str, key: T::TokenableKey) -> Builder<T> {
    laravel::model::__query::<T>().filter(col("tokenable_type").eq(tokenable_type) & col("tokenable_id").eq(key))
}

/// Sets the token's `last_used_at` (and `updated_at`, when the model has it) to now, in the
/// database and on `token`, as saving Sanctum's model does.
///
/// # Errors
///
/// Fails when the database query fails.
pub(crate) async fn touch_last_used<T: AccessTokenModel>(token: &mut T) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    let mut values = Values::new().set("last_used_at", now);
    if let Some(stamp) = &T::META.updated_at {
        values = values.set(stamp.name, now);
    }

    laravel::db::table(T::META.table)
        .filter(by_key::<T>(key_of(token)))
        .update(values)
        .await?;

    token.set_last_used_at(now);
    if let Some(stamp) = &T::META.updated_at {
        (stamp.set)(token, now);
    }

    Ok(())
}

/// Deletes the token's row.
///
/// # Errors
///
/// Fails when the database query fails.
pub(crate) async fn delete<T: AccessTokenModel>(token: &T) -> laravel::Result<()> {
    laravel::db::table(T::META.table)
        .filter(by_key::<T>(key_of(token)))
        .delete()
        .await?;

    Ok(())
}

/// Inserts a token row with `values`, giving it a key as the model's key type does (the database
/// for an integer, a new UUID or ULID otherwise), and loads it by its hash, which is unique.
///
/// # Errors
///
/// Fails when the token model's key must be given by the application, or when the database
/// query fails.
pub(crate) async fn insert<T: AccessTokenModel>(values: Values, token_hash: &str) -> laravel::Result<T> {
    let values = match <T::Key as ModelKey>::source() {
        KeySource::Database => values,
        KeySource::Generated(key) => values.set(T::META.key.name(), key),
        KeySource::Input => {
            return Err(laravel::abort_with(
                500,
                format!(
                    "`{}` has a key that the application must set, so Sanctum can't create its tokens",
                    T::META.name
                ),
            ));
        }
    };

    laravel::db::table(T::META.table).insert(values).await?;

    laravel::model::__query::<T>()
        .filter(col("token").eq(token_hash))
        .first()
        .await?
        .ok_or_else(|| laravel::abort_with(500, "the new personal access token wasn't found"))
}
