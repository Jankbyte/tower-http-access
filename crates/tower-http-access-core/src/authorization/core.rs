//! Shared authorization contracts, identity adapters, decisions, and failure handling.

use crate::{SecurityResponse, response::empty_response};
use futures_util::future::BoxFuture;
use http::{StatusCode, request::Parts};
use std::{future::Future, marker::PhantomData, sync::Arc};

/// Authorizes an identity against borrowed HTTP request parts.
///
/// The source of permissions may be, for example:
///
/// * [`Self::Authentication`] - we can store permissions/roles inside authentication, and extract
///   that on authentication layer, but verify here.
/// * Database - we can store permissions in some database, find permissions by [`Self::Authentication`] principals
///   and check the request metadata.
///
pub trait AuthorizationProvider: Send + Sync {
    /// The authentication type.
    type Authentication;
    /// Error produced by `authorize` method.
    type Error: std::error::Error;

    fn authorize<'a>(
        &'a self,
        authentication: Option<&'a Self::Authentication>,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Self::Error>>;
}

/// Forwards authorization to a shared provider, including trait objects.
impl<P: AuthorizationProvider + ?Sized> AuthorizationProvider for Arc<P> {
    type Authentication = P::Authentication;
    type Error = P::Error;

    fn authorize<'a>(
        &'a self,
        authentication: Option<&'a Self::Authentication>,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Self::Error>> {
        self.as_ref().authorize(authentication, request)
    }
}

/// Adapters for authorization providers.
pub trait AuthorizationProviderExt: AuthorizationProvider + Sized {
    /// Convert an authenticated identity before passing it to this provider.
    ///
    /// The mapper runs only for authenticated requests. Anonymous requests are passed through as
    /// `None`, and the original identity in request extensions remains available to handlers.
    /// Conversion is synchronous and produces an owned value used only during authorization.
    ///
    /// Use this when an authorization provider from an external crate expects its own principal
    /// type, while your authenticator produces an application-specific identity. The adapted
    /// provider accepts the application's identity and converts it to the external principal
    /// without changing either type or replacing the identity stored by authentication middleware.
    /// The underlying provider's decisions and errors are returned unchanged.
    ///
    /// ```
    /// use tower_http_access_core::authorization::AuthenticatedAuthorizationProvider;
    /// use tower_http_access_core::authorization::AuthorizationProviderExt;
    ///
    /// struct AppUser { id: u64 }
    ///
    /// let provider = AuthenticatedAuthorizationProvider::<String>::new()
    ///     .map(|user: &AppUser| user.id.to_string());
    /// ```
    ///
    /// For an external authorization integration, adapt a provider whose authentication type is
    /// the external crate's principal. Here `ExternalPrincipal` stands in for that crate's type:
    ///
    /// ```
    /// use tower_http_access_core::authorization::{AuthorizationProviderExt, AuthorizationProvider};
    ///
    /// struct AppUser {
    ///     id: u64,
    ///     roles: Vec<String>,
    /// }
    ///
    /// struct ExternalPrincipal {
    ///     subject: String,
    ///     roles: Vec<String>,
    /// }
    ///
    /// fn adapt_external_provider<P>(provider: P)
    ///     -> impl AuthorizationProvider<Authentication = AppUser, Error = P::Error>
    /// where
    ///     P: AuthorizationProvider<Authentication = ExternalPrincipal>,
    /// {
    ///     provider.map(|user: &AppUser| ExternalPrincipal {
    ///         subject: user.id.to_string(),
    ///         roles: user.roles.clone(),
    ///     })
    /// }
    /// ```
    ///
    /// The external provider must implement [`AuthorizationProvider`] directly or through a local
    /// wrapper. This mapper performs local conversion; conversions requiring asynchronous I/O
    /// need a custom provider implementation.
    fn map<A, F>(self, mapper: F) -> MapAuthorization<Self, F, A>
    where
        A: Sync,
        F: Fn(&A) -> Self::Authentication + Send + Sync,
    {
        MapAuthorization {
            inner: self,
            mapper,
            authentication: PhantomData,
        }
    }
}

impl<P: AuthorizationProvider> AuthorizationProviderExt for P {}

/// An authorization provider that converts its input identity before delegating.
pub struct MapAuthorization<P, F, A> {
    inner: P,
    mapper: F,
    authentication: PhantomData<fn() -> A>,
}

impl<P: Clone, F: Clone, A> Clone for MapAuthorization<P, F, A> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            mapper: self.mapper.clone(),
            authentication: PhantomData,
        }
    }
}

impl<P, F, A> AuthorizationProvider for MapAuthorization<P, F, A>
where
    P: AuthorizationProvider,
    P::Authentication: Send,
    A: Sync,
    F: Fn(&A) -> P::Authentication + Send + Sync,
{
    type Authentication = A;
    type Error = P::Error;

    fn authorize<'a>(
        &'a self,
        authentication: Option<&'a A>,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Self::Error>> {
        Box::pin(async move {
            let mapped = authentication.map(&self.mapper);
            self.inner.authorize(mapped.as_ref(), request).await
        })
    }
}

/// Authorization success result, with optional behavior.
///
/// The success result of [`AuthorizationProvider`].
#[derive(Debug)]
pub enum AuthorizationDecision {
    /// Authorization success.
    Allow,
    /// Authorization denied by some reasons.
    Deny(AuthorizationDenial),
}

/// Reasons why authorization failed. Part of [`AuthorizationDecision`].
#[derive(Debug)]
pub enum AuthorizationDenial {
    /// Target request not authenticated, so authentication required.
    AuthenticationRequired,
    /// Request is authenticated, but target authentication does not have
    /// required permissions.
    InsufficientPermissions,
    /// Supply a response to the authorization failure handler. The default handler
    /// returns it unchanged; custom handlers may inspect, modify, or replace it.
    /// The layer adapts its byte body to the inner service's response body type.
    /// Composed providers preserve this response and stop evaluating later policies.
    ///
    /// # Examples
    ///
    /// ```
    /// use bytes::Bytes;
    /// use http::{Response, StatusCode};
    /// use tower_http_access_core::authorization::AuthorizationDecision;
    /// use tower_http_access_core::authorization::AuthorizationDenial;
    ///
    /// let response = Response::builder()
    ///     .status(StatusCode::FORBIDDEN)
    ///     .header("content-type", "text/plain")
    ///     .body(Bytes::from_static(b"Office network required"))
    ///     .unwrap();
    /// let decision = AuthorizationDecision::Deny(AuthorizationDenial::Custom(response));
    /// ```
    Custom(SecurityResponse),
}

#[derive(Debug, thiserror::Error)]
pub enum AuthorizationFailure<E> {
    #[error("authorization denied: {0:?}")]
    Denied(AuthorizationDenial),
    #[error("authorization provider failed")]
    Provider(#[source] E),
}

/// Renders authorization failures asynchronously using borrowed request metadata.
pub trait AuthorizationFailureHandler<E>: Send + Sync {
    fn handle<'a>(
        &'a self,
        request: &'a Parts,
        failure: AuthorizationFailure<E>,
    ) -> BoxFuture<'a, SecurityResponse>;
}

/// Closure futures must own their data; clone needed request metadata before the async block.
impl<E, F, Fut> AuthorizationFailureHandler<E> for F
where
    F: Fn(&Parts, AuthorizationFailure<E>) -> Fut + Send + Sync,
    Fut: Future<Output = SecurityResponse> + Send + 'static,
{
    fn handle<'a>(
        &'a self,
        request: &'a Parts,
        failure: AuthorizationFailure<E>,
    ) -> BoxFuture<'a, SecurityResponse> {
        Box::pin(self(request, failure))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultAuthorizationFailureHandler;

impl<E> AuthorizationFailureHandler<E> for DefaultAuthorizationFailureHandler {
    fn handle<'a>(
        &'a self,
        _: &'a Parts,
        failure: AuthorizationFailure<E>,
    ) -> BoxFuture<'a, SecurityResponse> {
        let response = empty_response(match failure {
            AuthorizationFailure::Denied(AuthorizationDenial::AuthenticationRequired) => {
                // NOTE: never happens, because will be delegated to authentication entry point
                StatusCode::UNAUTHORIZED
            }
            AuthorizationFailure::Denied(AuthorizationDenial::InsufficientPermissions) => {
                StatusCode::FORBIDDEN
            }
            AuthorizationFailure::Provider(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AuthorizationFailure::Denied(AuthorizationDenial::Custom(response)) => {
                return Box::pin(std::future::ready(response));
            }
        });
        Box::pin(std::future::ready(response))
    }
}

#[cfg(test)]
mod relaxed_bounds_tests {
    use super::*;
    use std::{fmt, rc::Rc};
    struct Provider;
    #[derive(Debug)]
    struct LocalError(Rc<()>);
    impl fmt::Display for LocalError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "local error ({})", Rc::strong_count(&self.0))
        }
    }
    impl std::error::Error for LocalError {}
    impl AuthorizationProvider for Provider {
        type Authentication = Rc<()>;
        type Error = LocalError;
        fn authorize<'a>(
            &'a self,
            identity: Option<&'a Rc<()>>,
            _: &'a Parts,
        ) -> BoxFuture<'a, Result<AuthorizationDecision, LocalError>> {
            let authenticated = identity.is_some();
            Box::pin(async move {
                if authenticated {
                    Ok(AuthorizationDecision::Allow)
                } else {
                    Err(LocalError(Rc::new(())))
                }
            })
        }
    }
    #[tokio::test]
    async fn accepts_local_identity_and_error() {
        let (parts, _) = http::Request::new(()).into_parts();
        let identity = Rc::new(());
        assert!(matches!(
            Provider.authorize(Some(&identity), &parts).await,
            Ok(AuthorizationDecision::Allow)
        ));
        assert!(Provider.authorize(None, &parts).await.is_err());
    }
}

#[cfg(test)]
mod borrowed_failure_handler_tests {
    use super::*;
    use std::{convert::Infallible, rc::Rc};

    struct BorrowedHandler<'a>(&'a str);
    impl<E> AuthorizationFailureHandler<E> for BorrowedHandler<'_> {
        fn handle<'a>(
            &'a self,
            request: &'a Parts,
            _: AuthorizationFailure<E>,
        ) -> BoxFuture<'a, SecurityResponse> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                assert_eq!(self.0, "denied");
                assert_eq!(request.uri.path(), "/");
                empty_response(StatusCode::FORBIDDEN)
            })
        }
    }

    #[tokio::test]
    async fn handlers_can_borrow_local_data_and_consume_local_errors() {
        let message = String::from("denied");
        let (parts, _) = http::Request::new(()).into_parts();
        let response = DefaultAuthorizationFailureHandler
            .handle(&parts, AuthorizationFailure::Provider(Rc::new(())))
            .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let handler = BorrowedHandler(&message);
        let response = handler
            .handle(&parts, AuthorizationFailure::Provider(Rc::new(())))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let closure = |_: &Parts, _: AuthorizationFailure<Infallible>| {
            assert_eq!(message, "denied");
            async { empty_response(StatusCode::FORBIDDEN) }
        };
        assert_eq!(
            closure
                .handle(
                    &parts,
                    AuthorizationFailure::Denied(AuthorizationDenial::InsufficientPermissions)
                )
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
}
