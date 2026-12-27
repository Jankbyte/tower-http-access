//! Authentication contracts, typed identities, errors, and adapters.

use crate::{SecurityResponse, response::empty_response};
use futures_util::future::BoxFuture;
use http::{StatusCode, request::Parts};
use std::{error::Error, future::Future, sync::Arc};

use super::AuthenticationEntryPoint;

pub type BoxError = Box<dyn Error + Send + Sync>;

/// A typed identity produced by successful request authentication.
///
/// Authentication middleware stores this wrapper in request extensions instead of storing `A`
/// directly. This distinguishes an authenticated identity from unrelated extension values of the
/// same type.
///
/// With the `axum` feature, use it as an extractor when authentication is required, or wrap it in [`Option`]
/// when a handler also accepts anonymous requests:
///
/// ```rust
/// use tower_http_access_core::authentication::Authenticated;
///
/// # #[derive(Clone)]
/// # struct User;
/// # async fn required_example(
/// Authenticated(user): Authenticated<User>,
/// # ) {}
/// # async fn optional_example(
/// authentication: Option<Authenticated<User>>,
/// # ) {}
/// ```
///
/// A missing required identity uses Axum's standard extension rejection. Scheme-specific
/// unauthenticated responses, such as a Basic `WWW-Authenticate` challenge, remain the
/// authorization layer's responsibility.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authenticated<A>(pub A);

impl<A> Authenticated<A> {
    /// Wrap an authenticated identity.
    pub fn new(authentication: A) -> Self {
        Self(authentication)
    }

    /// Borrow the authenticated identity.
    pub fn as_inner(&self) -> &A {
        &self.0
    }

    /// Consume the wrapper and return the authenticated identity.
    pub fn into_inner(self) -> A {
        self.0
    }
}

/// The error, that present reason why authentication failed.
#[derive(Debug)]
pub enum Reason {
    /// The authentication credentials was wrong.
    ///
    /// For example, username or password was wrong.
    WrongCredentials,
    /// Error occurred when internal server error happens.
    ///
    /// For example, it can thrown if database with users disconnected.
    Internal(BoxError),
}

/// Authentication failure with an optional custom response.
///
/// The error produces by [`RequestAuthenticator::authenticate`], when authentication failed.
#[derive(Debug)]
pub struct AuthenticatorError {
    reason: Reason,
    response: Option<SecurityResponse>,
}

impl std::fmt::Display for AuthenticatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.reason {
            Reason::WrongCredentials => f.write_str("wrong credentials"),
            Reason::Internal(error) => write!(f, "internal authenticator error: {error}"),
        }
    }
}

impl Error for AuthenticatorError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.reason {
            Reason::WrongCredentials => None,
            Reason::Internal(error) => Some(error.as_ref()),
        }
    }
}

impl AuthenticatorError {
    /// Create error with wrong credentials reason.
    pub fn invalid_credentials() -> Self {
        Self {
            reason: Reason::WrongCredentials,
            response: None,
        }
    }

    /// Create error from another unexpected error.
    pub fn internal<T>(error: T) -> Self
    where
        T: Error + Send + Sync + 'static,
    {
        Self {
            reason: Reason::Internal(Box::new(error)),
            response: None,
        }
    }

    /// Get failed reason.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use tower_http_access_core::authentication::{Reason, AuthenticatorError};
    /// let error = AuthenticatorError::invalid_credentials();
    /// match error.reason() {
    ///     Reason::WrongCredentials => (),
    ///     _ => panic!("Never happens")   
    /// }
    /// ```
    pub fn reason(&self) -> &Reason {
        &self.reason
    }

    /// Create an authentication error with a custom response.
    ///
    /// When you create error with this function, reason will be used only as part of error description (for logging and e.g.).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use tower_http_access_core::{SecurityResponse, authentication::{Reason, AuthenticatorError}};
    /// use bytes::Bytes;
    /// use http::StatusCode;
    ///
    /// let response: SecurityResponse = http::Response::builder()
    ///     .status(StatusCode::UNAUTHORIZED)
    ///     .header("content-type", "application/json")
    ///     .body(Bytes::from_static(b"{\"error\":\"Wrong credentials\"}"))
    ///     .unwrap();
    ///
    /// let _ = AuthenticatorError::with_response(Reason::WrongCredentials, response);
    /// ```
    pub fn with_response(reason: Reason, response: SecurityResponse) -> Self {
        Self {
            reason,
            response: Some(response),
        }
    }

    /// Convert error into HTTP-response.
    ///
    /// Behavior of converting: if it has custom [`SecurityResponse`] (was created with [`Self::with_response`]), so it will be used as response.
    /// Otherwise, it produces *401* if reason is [`Reason::WrongCredentials`] or *500* if reason is [`Reason::Internal`].
    pub fn into_security_response(self) -> SecurityResponse {
        self.response.unwrap_or_else(|| {
            empty_response(match self.reason {
                Reason::WrongCredentials => StatusCode::UNAUTHORIZED,
                Reason::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            })
        })
    }
}

/// Present success state of authentication.
///
/// Uses by [`RequestAuthenticator`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthenticationAttempt<A> {
    /// The result of authentication, when target authenticator is not applicable.
    ///
    /// For example, an HTTP Basic authenticator can return this when a request has no
    /// `Authorization` header or uses a different authentication scheme.
    ///
    NotApplicable,
    /// Success authenticated, where value is result of authentication.
    Authenticated(A),
}

impl<A> AuthenticationAttempt<A> {
    fn map<B>(self, mapper: impl FnOnce(A) -> B) -> AuthenticationAttempt<B> {
        match self {
            Self::NotApplicable => AuthenticationAttempt::NotApplicable,
            Self::Authenticated(authentication) => {
                AuthenticationAttempt::Authenticated(mapper(authentication))
            }
        }
    }
}

/// The authentication result, produced by [`RequestAuthenticator`].
pub type AuthenticationResult<A> = Result<AuthenticationAttempt<A>, AuthenticatorError>;

/// Accept HTTP-request and tries to convert into authentication.
///
/// # Contract
/// The every authenticator must be implementated with next contract:
///
/// * If target authenticator does not support current request, it must return success [`Result::Ok`] with [`AuthenticationAttempt::NotApplicable`]
/// * If target authenticator can authenticate this request, but credentials is wrong/invalid, so it must return [`Result::Err`], where reason is
///   [`Reason::WrongCredentials`]. Usually, the response code of this sutuations is *401*.
/// * If target authenticator can authenticate this request, but authentication failed by internal reasons, it must return [`Result::Err`] where reason
///   is [`Reason::Internal`]. Usually, the response code is *500*.
///
/// # Restrictions
///
/// Authenticators do not read the request body. For form login, use the
/// `tower-form-login` crate or an application-defined login endpoint.
///
pub trait RequestAuthenticator: Send + Sync {
    /// The result of success authentication.
    ///
    /// For example, it may username or session ID.
    type Authentication;

    /// Authenticate target request and get result.
    fn authenticate<'a>(
        &'a self,
        parts: &'a Parts,
    ) -> BoxFuture<'a, AuthenticationResult<Self::Authentication>>;
}

/// Forwards authentication to a shared authenticator, including trait objects.
impl<A: RequestAuthenticator + ?Sized> RequestAuthenticator for Arc<A> {
    type Authentication = A::Authentication;

    fn authenticate<'a>(
        &'a self,
        parts: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthenticationAttempt<Self::Authentication>, AuthenticatorError>>
    {
        A::authenticate(self, parts)
    }
}

/// Extensions for authenticator.
pub trait RequestAuthenticatorExt: RequestAuthenticator + Sized {
    /// Convert one authentication type into another type.
    ///
    /// It may be useful for situations, when authenticator has different type than you need.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use tower_http_access_core::{
    ///    authentication::{
    ///        AuthenticationAttempt, RequestAuthenticator, RequestAuthenticatorExt
    ///    }
    /// };
    /// use http::request::Parts;
    ///
    /// let authenticator = |_: &Parts| {
    ///    Box::pin(async {
    ///        Ok::<AuthenticationAttempt<String>, _>(AuthenticationAttempt::Authenticated("Alex".to_owned()))
    ///    })
    /// };
    ///
    /// struct User(String);
    ///
    /// let mapped_authenticator = authenticator.map(|username: String| User(username));
    /// ```
    fn map<F, A>(self, mapper: F) -> MapAuthentication<Self, F>
    where
        F: Fn(Self::Authentication) -> A,
    {
        MapAuthentication {
            inner: self,
            mapper,
        }
    }
}

impl<T: RequestAuthenticator> RequestAuthenticatorExt for T {}

/// Adapter for converting [`AuthenticationAttempt`] to another type.
#[derive(Clone)]
pub struct MapAuthentication<T, F> {
    inner: T,
    mapper: F,
}

impl<T, F, A> RequestAuthenticator for MapAuthentication<T, F>
where
    T: RequestAuthenticator,
    F: Fn(T::Authentication) -> A + Send + Sync,
{
    type Authentication = A;

    fn authenticate<'a>(
        &'a self,
        parts: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthenticationAttempt<Self::Authentication>, AuthenticatorError>>
    {
        Box::pin(async move {
            self.inner
                .authenticate(parts)
                .await
                .map(|attempt| attempt.map(&self.mapper))
        })
    }
}

impl<T, F> AuthenticationEntryPoint for MapAuthentication<T, F>
where
    T: AuthenticationEntryPoint,
    F: Send + Sync,
{
    fn commence<'a>(&'a self, request: &'a Parts) -> BoxFuture<'a, SecurityResponse> {
        self.inner.commence(request)
    }
}

/// Create authenticator from closure.
impl<F, Fut, A> RequestAuthenticator for F
where
    F: Fn(&Parts) -> Fut + Send + Sync,
    Fut: Future<Output = Result<AuthenticationAttempt<A>, AuthenticatorError>> + Send + 'static,
{
    type Authentication = A;

    fn authenticate<'a>(
        &'a self,
        parts: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthenticationAttempt<A>, AuthenticatorError>> {
        Box::pin(self(parts))
    }
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
