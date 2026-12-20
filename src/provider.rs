//! Sanctum's service provider.

use std::any::{Any, TypeId};
use std::sync::Arc;

use laravel::auth::Authenticatable;
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::Request;

use crate::config::SanctumConfig;
use crate::console::TokenTables;
use crate::guard::{AuthenticateToken, Callbacks, Guard, check_guard};
use crate::has_api_tokens::HasApiTokens;
use crate::http::{EnsureFrontendRequestsAreStateful, csrf_cookie};
use crate::sanctum::ActingAs;

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers a [`Guard`] for one tokenable model.
type RegisterGuard = fn(&mut Registrar);

/// Registers Sanctum's configuration, migration, `sanctum` guards, CSRF cookie route, and
/// `sanctum:prune-expired` command.
///
/// Register it in `src/app.rs` with the user model the `sanctum` guard authenticates:
///
/// ```ignore
/// use laravel_sanctum::SanctumServiceProvider;
///
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(SanctumServiceProvider::new().guard::<User>());
///     })
/// ```
#[derive(Clone)]
pub struct SanctumServiceProvider {
    guards: Vec<RegisterGuard>,
    token_tables: TokenTables,
    callbacks: Callbacks,
    stateful_api: bool,
    registers_migrations: bool,
}

impl Default for SanctumServiceProvider {
    fn default() -> Self {
        Self {
            guards: Vec::new(),
            token_tables: TokenTables::default(),
            callbacks: Callbacks::default(),
            stateful_api: false,
            registers_migrations: true,
        }
    }
}

impl SanctumServiceProvider {
    /// Creates the provider, without guards.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the `sanctum` guard for the tokenable model `U`, so
    /// [`authenticate::<U>()`](crate::authenticate) can protect routes. This is the
    /// `auth.guards.sanctum` guard that Sanctum's provider adds; register it once for each model
    /// that issues tokens.
    pub fn guard<U: HasApiTokens + Authenticatable>(mut self) -> Self {
        self.guards.push(|app| {
            app.singleton(async |_| Ok(Guard::<U>::new()));
        });
        self.token_tables
            .0
            .push(<U::Token as laravel::model::Model>::META.table);
        self
    }

    /// Reads the access token from requests with `retrieve` instead of from their
    /// `Authorization: Bearer` header: `Sanctum::getAccessTokenFromRequestUsing`.
    ///
    /// ```ignore
    /// SanctumServiceProvider::new()
    ///     .guard::<User>()
    ///     .get_access_token_from_request_using(|request| request.header("x-auth-token").map(str::to_owned))
    /// ```
    pub fn get_access_token_from_request_using<F>(mut self, retrieve: F) -> Self
    where
        F: Fn(&Request) -> Option<String> + Send + Sync + 'static,
    {
        self.callbacks.retrieve = Some(Arc::new(retrieve));
        self
    }

    /// Decides whether the access tokens of the tokenable model `U` are valid with
    /// `authenticate`, which receives the token, the model it belongs to (when it still exists)
    /// and whether Sanctum found it valid: `Sanctum::authenticateAccessTokensUsing`.
    ///
    /// ```ignore
    /// SanctumServiceProvider::new()
    ///     .guard::<User>()
    ///     .authenticate_access_tokens_using::<User, _>(|_token, user, is_valid| {
    ///         is_valid && user.is_some_and(User::is_active)
    ///     })
    /// ```
    pub fn authenticate_access_tokens_using<U, F>(mut self, authenticate: F) -> Self
    where
        U: HasApiTokens,
        F: Fn(&U::Token, Option<&U>, bool) -> bool + Send + Sync + 'static,
    {
        let authenticate: AuthenticateToken<U> = Arc::new(authenticate);
        self.callbacks
            .authenticate
            .insert(TypeId::of::<U>(), Arc::new(authenticate) as Arc<dyn Any + Send + Sync>);
        self
    }

    /// Prepends [`EnsureFrontendRequestsAreStateful`] to the `api` group, as
    /// `$middleware->statefulApi()` does in `bootstrap/app.php`.
    pub fn stateful_api(mut self) -> Self {
        self.stateful_api = true;
        self
    }

    /// Doesn't register Sanctum's migration, for an application that creates the
    /// `personal_access_tokens` table in a migration of its own.
    pub fn ignore_migrations(mut self) -> Self {
        self.registers_migrations = false;
        self
    }
}

impl ServiceProvider for SanctumServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.callbacks.clone());
        app.instance(self.token_tables.clone());
        app.instance(ActingAs::default());

        for register in &self.guards {
            register(app);
        }

        if self.registers_migrations {
            app.migrations().add(migrations());
        }

        app.discover(env!("CARGO_CRATE_NAME"));

        let config = app.config().section::<SanctumConfig>().clone();

        if config.routes {
            let prefix = format!("/{}", config.prefix.trim_matches('/'));

            app.routing().web(move |route| {
                route.prefix(&prefix).group(|route| {
                    route.get("/csrf-cookie", csrf_cookie);
                });
            });
        }

        if self.stateful_api {
            app.middleware().api(|api| {
                api.prepend(EnsureFrontendRequestsAreStateful::new());
            });
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        for guard in &app.config().section::<SanctumConfig>().guard {
            check_guard(guard)?;
        }

        Ok(())
    }
}
