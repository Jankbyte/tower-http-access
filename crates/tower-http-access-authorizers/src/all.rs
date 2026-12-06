use futures_util::future::BoxFuture;
use http::request::Parts;
use tower_http_access_core::authorization::{AuthorizationDecision, AuthorizationProvider};

/// Error returned by a provider in an all-of authorization chain.
///
/// The original provider error is available through [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
#[error("authorization provider failed: {source}")]
pub struct AllAuthorizationError {
    #[source]
    source: Box<dyn std::error::Error + Send + Sync>,
}

/// Building an all-of authorization chain requires at least one provider.
#[derive(Debug, thiserror::Error)]
#[error("at least one authorization provider is required")]
pub struct EmptyAuthorizationProviders;

type Provider<A> =
    Box<dyn AuthorizationProvider<Authentication = A, Error = AllAuthorizationError>>;

struct ProviderAdapter<P>(P);

impl<P> AuthorizationProvider for ProviderAdapter<P>
where
    P: AuthorizationProvider,
    P::Error: Send + Sync + 'static,
{
    type Authentication = P::Authentication;
    type Error = AllAuthorizationError;

    fn authorize<'a>(
        &'a self,
        authentication: Option<&'a Self::Authentication>,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Self::Error>> {
        let future = self.0.authorize(authentication, request);
        Box::pin(async move {
            future.await.map_err(|error| AllAuthorizationError {
                source: Box::new(error),
            })
        })
    }
}

/// Allows a request only when every configured provider allows it.
///
/// Providers run sequentially in registration order, receiving the same optional identity and
/// request parts. The first denial or error is returned immediately; later providers are skipped.
/// Anonymous requests are passed to each provider as `None`, so each provider determines whether
/// authentication is required. Providers may have different error types; errors are wrapped in
/// [`AllAuthorizationError`] with their original source preserved.
///
/// # Examples
///
/// Example, where provider checks IP-address first, and then check is user authenticated:
///
/// ```
/// use std::{convert::Infallible, net::{IpAddr, Ipv4Addr}};
/// use futures_util::future::BoxFuture;
/// use http::{Request, request::Parts};
/// use tower_http_access_authorizers::AllAuthorizationProvider;
/// use tower_http_access_core::authorization::{
///     AuthenticatedAuthorizationProvider, AuthorizationDecision, AuthorizationDenial,
///     AuthorizationProvider,
/// };
///
/// struct AllowedIp(IpAddr);
///
/// impl AuthorizationProvider for AllowedIp {
///     type Authentication = String;
///     type Error = Infallible;
///
///     fn authorize<'a>(
///         &'a self,
///         _: Option<&'a String>,
///         request: &'a Parts,
///     ) -> BoxFuture<'a, Result<AuthorizationDecision, Infallible>> {
///         let allowed = request.extensions.get::<IpAddr>() == Some(&self.0);
///         Box::pin(async move {
///             Ok(if allowed {
///                 AuthorizationDecision::Allow
///             } else {
///                 AuthorizationDecision::Deny(AuthorizationDenial::InsufficientPermissions)
///             })
///         })
///     }
/// }
///
/// #[tokio::main(flavor = "current_thread")]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let allowed_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
///     let provider = AllAuthorizationProvider::<String>::builder()
///         .with(AllowedIp(allowed_ip))
///         .with(AuthenticatedAuthorizationProvider::<String>::new())
///         .build()?;
///
///     let (mut parts, _) = Request::new(()).into_parts();
///     let user = String::from("alex");
///
///     // No client IP: deny even an authenticated user.
///     assert!(matches!(provider.authorize(Some(&user), &parts).await?,
///         AuthorizationDecision::Deny(AuthorizationDenial::InsufficientPermissions)));
///     parts.extensions.insert(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)));
///     assert!(matches!(provider.authorize(Some(&user), &parts).await?,
///         AuthorizationDecision::Deny(AuthorizationDenial::InsufficientPermissions)));
///
///     parts.extensions.insert(allowed_ip);
///     // Allowed IP, anonymous user: require authentication.
///     assert!(matches!(provider.authorize(None, &parts).await?,
///         AuthorizationDecision::Deny(AuthorizationDenial::AuthenticationRequired)));
///     // Both checks pass.
///     assert!(matches!(provider.authorize(Some(&user), &parts).await?,
///         AuthorizationDecision::Allow));
///     Ok(())
/// }
/// ```
pub struct AllAuthorizationProvider<A> {
    providers: Vec<Provider<A>>,
}

impl<A> AllAuthorizationProvider<A> {
    /// Start configuring an all-of chain. Building an empty chain returns an error.
    pub fn builder() -> AllAuthorizationProviderBuilder<A> {
        AllAuthorizationProviderBuilder {
            providers: Vec::new(),
        }
    }
}

/// Collects providers for an [`AllAuthorizationProvider`].
pub struct AllAuthorizationProviderBuilder<A> {
    providers: Vec<Provider<A>>,
}

impl<A> AllAuthorizationProviderBuilder<A> {
    /// Append a provider. All providers must accept the same identity type.
    pub fn with<P>(mut self, provider: P) -> Self
    where
        P: AuthorizationProvider<Authentication = A> + 'static,
        P::Error: Send + Sync + 'static,
    {
        self.providers.push(Box::new(ProviderAdapter(provider)));
        self
    }

    /// Build a nonempty chain, rejecting accidental empty configurations.
    pub fn build(self) -> Result<AllAuthorizationProvider<A>, EmptyAuthorizationProviders> {
        if self.providers.is_empty() {
            return Err(EmptyAuthorizationProviders);
        }
        Ok(AllAuthorizationProvider {
            providers: self.providers,
        })
    }
}

impl<A: Send + Sync> AuthorizationProvider for AllAuthorizationProvider<A> {
    type Authentication = A;
    type Error = AllAuthorizationError;

    fn authorize<'a>(
        &'a self,
        authentication: Option<&'a A>,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Self::Error>> {
        Box::pin(async move {
            for provider in self.providers.iter() {
                match provider.authorize(authentication, request).await? {
                    AuthorizationDecision::Allow => (),
                    denial => return Ok(denial),
                }
            }
            Ok(AuthorizationDecision::Allow)
        })
    }
}
