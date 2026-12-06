use axum::{
    body::Body,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use futures_util::future::BoxFuture;
use http::request::Parts;
use std::{
    convert::Infallible,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::Mutex;
use tower_http_access_authorizers::AllAuthorizationProvider;
use tower_http_access_core::{
    authentication::{AuthenticationAttempt, AuthenticatorError},
    authorization::{
        AuthenticatedAuthorizationProvider, AuthorizationDecision, AuthorizationDenial,
        AuthorizationProvider, AuthorizationProviderExt,
    },
    security_layer::SecurityLayer,
};
use tower_layer::Layer;
use tower_service::Service;

#[derive(Clone)]
struct Inner;

impl Service<Request> for Inner {
    type Response = Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Request) -> Self::Future {
        Box::pin(async { Ok("allowed".into_response()) })
    }
}
struct ErrorProvider;

impl AuthorizationProvider for ErrorProvider {
    type Authentication = String;
    type Error = io::Error;

    fn authorize<'a>(
        &'a self,
        _: Option<&'a Self::Authentication>,
        _: &'a Parts,
    ) -> Pin<Box<dyn Future<Output = Result<AuthorizationDecision, Self::Error>> + Send + 'a>> {
        Box::pin(async { Err(io::Error::other("policy store unavailable")) })
    }
}

struct MappedIdentityProvider;

impl AuthorizationProvider for MappedIdentityProvider {
    type Authentication = usize;
    type Error = io::Error;

    fn authorize<'a>(
        &'a self,
        authentication: Option<&'a usize>,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Self::Error>> {
        Box::pin(async move {
            // Yield so the adapter must retain the mapped value across an await.
            tokio::task::yield_now().await;
            if request.uri.path() == "/error" {
                return Err(io::Error::other("external authorization failed"));
            }
            Ok(match authentication {
                Some(4) => AuthorizationDecision::Allow,
                Some(_) => {
                    AuthorizationDecision::Deny(AuthorizationDenial::InsufficientPermissions)
                }
                None => AuthorizationDecision::Deny(AuthorizationDenial::AuthenticationRequired),
            })
        })
    }
}

pub(crate) fn assert_builtin_decision(
    actual: AuthorizationDecision,
    expected: AuthorizationDecision,
) {
    assert!(
        matches!(
            (&actual, &expected),
            (AuthorizationDecision::Allow, AuthorizationDecision::Allow)
                | (
                    AuthorizationDecision::Deny(AuthorizationDenial::AuthenticationRequired),
                    AuthorizationDecision::Deny(AuthorizationDenial::AuthenticationRequired)
                )
                | (
                    AuthorizationDecision::Deny(AuthorizationDenial::InsufficientPermissions),
                    AuthorizationDecision::Deny(AuthorizationDenial::InsufficientPermissions)
                )
        ),
        "expected {expected:?}, got {actual:?}"
    );
}

struct RecordingProvider {
    index: usize,
    calls: Arc<Mutex<Vec<usize>>>,
    decision: fn() -> AuthorizationDecision,
}

impl AuthorizationProvider for RecordingProvider {
    type Authentication = String;
    type Error = Infallible;

    fn authorize<'a>(
        &'a self,
        authentication: Option<&'a String>,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Infallible>> {
        Box::pin(async move {
            assert_eq!(authentication.map(String::as_str), Some("alex"));
            assert_eq!(request.uri.path(), "/private");
            self.calls.lock().await.push(self.index);
            tokio::task::yield_now().await;
            Ok((self.decision)())
        })
    }
}

#[test]
fn all_authorization_rejects_empty_chain() {
    assert!(
        AllAuthorizationProvider::<String>::builder()
            .build()
            .is_err()
    );
}

#[tokio::test]
async fn all_authorization_runs_in_order_and_stops_at_first_denial() {
    for denial in [
        None,
        Some((|| AuthorizationDenial::AuthenticationRequired) as fn() -> AuthorizationDenial),
        Some((|| AuthorizationDenial::InsufficientPermissions) as fn() -> AuthorizationDenial),
    ] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut builder = AllAuthorizationProvider::<String>::builder();
        for index in 0..3 {
            builder = builder.with(RecordingProvider {
                index,
                calls: Arc::clone(&calls),
                decision: if index == 1 {
                    match denial.map(|f| f()) {
                        Some(AuthorizationDenial::AuthenticationRequired) => || {
                            AuthorizationDecision::Deny(AuthorizationDenial::AuthenticationRequired)
                        },
                        Some(AuthorizationDenial::InsufficientPermissions) => || {
                            AuthorizationDecision::Deny(
                                AuthorizationDenial::InsufficientPermissions,
                            )
                        },
                        _ => || AuthorizationDecision::Allow,
                    }
                } else {
                    || AuthorizationDecision::Allow
                },
            });
        }
        let provider = builder.build().unwrap();
        let (parts, _) = Request::builder()
            .uri("/private")
            .body(Body::empty())
            .unwrap()
            .into_parts();
        let decision = provider
            .authorize(Some(&"alex".to_owned()), &parts)
            .await
            .unwrap();
        assert_builtin_decision(
            decision,
            denial
                .map(|f| AuthorizationDecision::Deny(f()))
                .unwrap_or(AuthorizationDecision::Allow),
        );
        assert_eq!(
            *calls.lock().await,
            if denial.is_some() {
                vec![0, 1]
            } else {
                vec![0, 1, 2]
            }
        );
    }
}

#[tokio::test]
async fn all_authorization_preserves_error_source_and_skips_later_providers() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let provider = AllAuthorizationProvider::<String>::builder()
        .with(AuthenticatedAuthorizationProvider::<String>::new())
        .with(ErrorProvider)
        .with(RecordingProvider {
            index: 0,
            calls: Arc::clone(&calls),
            decision: || AuthorizationDecision::Allow,
        })
        .build()
        .unwrap();
    let (parts, _) = Request::new(Body::empty()).into_parts();
    let error = provider
        .authorize(Some(&"alex".to_owned()), &parts)
        .await
        .unwrap_err();
    let source = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<io::Error>()
        .unwrap();
    assert_eq!(source.to_string(), "policy store unavailable");
    assert!(calls.lock().await.is_empty());
}

#[tokio::test]
async fn all_authorization_integrates_with_mapper_and_http_failure_handling() {
    for (identity, path, expected) in [
        (None, "/", StatusCode::UNAUTHORIZED),
        (Some("alex"), "/", StatusCode::OK),
        (Some("a"), "/", StatusCode::FORBIDDEN),
        (Some("alex"), "/error", StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let provider = AllAuthorizationProvider::<String>::builder()
            .with(AuthenticatedAuthorizationProvider::<String>::new())
            .with(MappedIdentityProvider.map(|identity: &String| identity.len()))
            .build()
            .unwrap();
        let mut service = SecurityLayer::new(
            move |_: &Parts| async move {
                Ok::<_, AuthenticatorError>(match identity {
                    Some(identity) => AuthenticationAttempt::Authenticated(identity.to_owned()),
                    None => AuthenticationAttempt::NotApplicable,
                })
            },
            Arc::new(provider),
        )
        .layer(Inner);
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        assert_eq!(service.call(request).await.unwrap().status(), expected);
    }
}

#[tokio::test]
async fn all_authorization_passes_anonymous_identity_through_to_provider() {
    let provider = AllAuthorizationProvider::<String>::builder()
        .with(
            AuthenticatedAuthorizationProvider::<String>::new()
                .map(|_: &String| -> String { panic!("anonymous identity must stay None") }),
        )
        .build()
        .unwrap();
    let (parts, _) = Request::new(Body::empty()).into_parts();
    assert!(matches!(
        provider.authorize(None, &parts).await.unwrap(),
        AuthorizationDecision::Deny(AuthorizationDenial::AuthenticationRequired)
    ));
}

#[derive(Clone, Debug)]
struct ResponseMarker;
#[derive(Clone)]
struct CustomDenialProvider;

impl AuthorizationProvider for CustomDenialProvider {
    type Authentication = String;
    type Error = Infallible;

    fn authorize<'a>(
        &'a self,
        _: Option<&'a String>,
        _: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Infallible>> {
        Box::pin(async {
            let mut response = http::Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header("www-authenticate", "ApiKey")
                .body(bytes::Bytes::from_static(b"office network required"))
                .unwrap();
            response.extensions_mut().insert(ResponseMarker);
            Ok(AuthorizationDecision::Deny(AuthorizationDenial::Custom(
                response,
            )))
        })
    }
}

struct UnreachableProvider;

impl AuthorizationProvider for UnreachableProvider {
    type Authentication = String;
    type Error = Infallible;

    fn authorize<'a>(
        &'a self,
        _: Option<&'a String>,
        _: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, Infallible>> {
        panic!("providers after a custom denial must not run")
    }
}

fn custom_denial_chain() -> impl AuthorizationProvider<
    Authentication = String,
    Error = tower_http_access_authorizers::AllAuthorizationError,
> {
    tower_http_access_authorizers::AllAuthorizationProvider::builder()
        .with(CustomDenialProvider)
        .with(UnreachableProvider)
        .build()
        .unwrap()
}

#[tokio::test]
async fn custom_denial_short_circuits_and_preserves_response() {
    let (parts, _) = Request::new(()).into_parts();
    let AuthorizationDecision::Deny(AuthorizationDenial::Custom(response)) =
        custom_denial_chain().authorize(None, &parts).await.unwrap()
    else {
        panic!("expected a custom denial")
    };
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.body(), "office network required");
    assert_eq!(response.headers()["www-authenticate"], "ApiKey");
    assert!(response.extensions().get::<ResponseMarker>().is_some());

    let service = SecurityLayer::new(
        |_: &Parts| async {
            Ok::<_, AuthenticatorError>(AuthenticationAttempt::<String>::NotApplicable)
        },
        Arc::new(custom_denial_chain()),
    )
    .authentication_entry_point(|_: &Parts| async {
        panic!("custom denials must bypass the authentication entry point")
    })
    .layer(Inner);
    let response = tower::ServiceExt::oneshot(service, Request::new(Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()["www-authenticate"], "ApiKey");
    assert!(response.extensions().get::<ResponseMarker>().is_some());
    assert_eq!(
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
        "office network required"
    );
}

#[cfg(feature = "req-auth-provider")]
#[tokio::test]
async fn request_rule_preserves_custom_denial_without_falling_through() {
    let provider =
        tower_http_access_authorizers::request::RequestAuthorizationProvider::<String>::builder()
            .request_matchers("/notes")
            .access(CustomDenialProvider)
            .any_request()
            .permit_all()
            .build()
            .unwrap();
    let (parts, _) = Request::builder()
        .uri("/notes")
        .body(())
        .unwrap()
        .into_parts();
    let AuthorizationDecision::Deny(AuthorizationDenial::Custom(response)) =
        provider.authorize(None, &parts).await.unwrap()
    else {
        panic!("expected the selected provider's custom response");
    };
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.body(), "office network required");
}
