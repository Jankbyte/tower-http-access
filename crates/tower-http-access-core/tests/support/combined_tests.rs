use super::*;
use crate::authentication::Reason;
use crate::authentication::AuthenticatorError;
use tower_http_access_authorizers::all::AllAuthorizationProvider;
use tower_http_access_core::authorization::AuthorizationProviderExt;
use tower_http_access_core::authorization::AuthenticatedAuthorizationProvider;
use crate::response::test_response;
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use std::{
    future::{poll_fn, ready},
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

#[derive(Clone)]
struct Authenticator {
    outcome: u8,
}

impl RequestAuthenticator for Authenticator {
    type Authentication = String;

    fn authenticate<'a>(
        &'a self,
        parts: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthenticationAttempt<String>, AuthenticatorError>> {
        Box::pin(async move {
            assert_eq!(parts.headers["x-auth"], "checked");
            match self.outcome {
                0 => Ok(AuthenticationAttempt::NotApplicable),
                1 => Ok(AuthenticationAttempt::Authenticated("alex".to_owned())),
                _ => Err(AuthenticatorError::with_response(
                    Reason::WrongCredentials,
                    test_response(StatusCode::UNAUTHORIZED, "invalid credentials"),
                )),
            }
        })
    }
}

struct Authorizer {
    identity: Option<&'static str>,
    outcome: u8,
    calls: Arc<AtomicUsize>,
}

impl AuthorizationProvider for Authorizer {
    type Authentication = String;
    type Error = io::Error;

    fn authorize<'a>(
        &'a self,
        identity: Option<&'a String>,
        parts: &'a Parts,
    ) -> BoxFuture<'a, Result<AuthorizationDecision, io::Error>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(identity.map(String::as_str), self.identity);
            assert!(parts.extensions.get::<Authenticated<String>>().is_none());
            assert_eq!(parts.headers["x-auth"], "checked");
            assert_eq!(parts.uri.path(), "/notes");
            tokio::task::yield_now().await;
            match self.outcome {
                0 => Ok(AuthorizationDecision::Allow),
                1 => Ok(AuthorizationDecision::Deny(
                    AuthorizationDenial::AuthenticationRequired,
                )),
                2 => Ok(AuthorizationDecision::Deny(
                    AuthorizationDenial::InsufficientPermissions,
                )),
                _ => Err(io::Error::other("policy store unavailable")),
            }
        })
    }
}

struct Inner {
    ready: bool,
    calls: Arc<AtomicUsize>,
    fail: bool,
}

impl Clone for Inner {
    fn clone(&self) -> Self {
        Self {
            ready: false,
            calls: Arc::clone(&self.calls),
            fail: self.fail,
        }
    }
}

impl Service<Request> for Inner {
    type Response = Response;
    type Error = io::Error;
    type Future = BoxFuture<'static, Result<Response, io::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        self.ready = true;
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request) -> Self::Future {
        assert!(
            self.ready,
            "must call the service instance that was polled ready"
        );
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail;
        Box::pin(async move {
            if fail {
                return Err(io::Error::other("inner service failed"));
            }
            assert_eq!(request.headers()["x-auth"], "checked");
            let identity = request
                .extensions()
                .get::<Authenticated<String>>()
                .map(|identity| identity.as_inner().clone())
                .unwrap_or("anonymous".to_owned());
            let body = to_bytes(request.into_body(), usize::MAX).await.unwrap();
            Ok(format!("{identity}:{}", String::from_utf8(body.to_vec()).unwrap()).into_response())
        })
    }
}

fn request() -> Request {
    Request::builder()
        .uri("/notes")
        .header("x-auth", "checked")
        .body(Body::from("payload"))
        .unwrap()
}

async fn execute<S: Service<Request>>(
    service: &mut S,
    request: Request,
) -> Result<S::Response, S::Error> {
    poll_fn(|cx| service.poll_ready(cx)).await?;
    service.call(request).await
}

#[tokio::test]
async fn passes_identity_directly_and_preserves_body_for_handler() {
    let calls = Arc::new(AtomicUsize::new(0));
    let authorizer: Arc<dyn AuthorizationProvider<Authentication = String, Error = io::Error>> =
        Arc::new(Authorizer {
            identity: Some("alex"),
            outcome: 0,
            calls: Arc::clone(&calls),
        });
    let layer = SecurityLayer::new(Authenticator { outcome: 1 }, authorizer);
    // The explicitly shared authorizer does not implement Clone.
    let mut service = layer
        .clone()
        .layer(Inner {
            ready: false,
            calls: Arc::clone(&calls),
            fail: false,
        })
        .clone();
    let response = execute(&mut service, request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        "alex:payload"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn anonymous_request_can_be_allowed_without_inserting_identity() {
    let layer = SecurityLayer::new(
        Authenticator { outcome: 0 },
        Arc::new(Authorizer {
            identity: None,
            outcome: 0,
            calls: Arc::new(AtomicUsize::new(0)),
        }),
    );
    let mut service = layer.layer(Inner {
        ready: false,
        calls: Arc::new(AtomicUsize::new(0)),
        fail: false,
    });
    let response = execute(&mut service, request()).await.unwrap();
    assert_eq!(
        to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        "anonymous:payload"
    );
}

#[tokio::test]
async fn authentication_failure_skips_authorization_and_inner_service() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = SecurityLayer::new(
        Authenticator { outcome: 2 },
        Arc::new(Authorizer {
            identity: None,
            outcome: 0,
            calls: Arc::clone(&calls),
        }),
    )
    .layer(Inner {
        ready: false,
        calls: Arc::clone(&calls),
        fail: false,
    });
    let response = execute(&mut service, request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        "invalid credentials"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn authorization_failures_use_default_responses_without_calling_inner() {
    for (outcome, status) in [
        (1, StatusCode::UNAUTHORIZED),
        (2, StatusCode::FORBIDDEN),
        (3, StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let inner_calls = Arc::new(AtomicUsize::new(0));
        let mut service = SecurityLayer::new(
            Authenticator { outcome: 0 },
            Arc::new(Authorizer {
                identity: None,
                outcome,
                calls: Arc::new(AtomicUsize::new(0)),
            }),
        )
        .layer(Inner {
            ready: false,
            calls: Arc::clone(&inner_calls),
            fail: false,
        });
        assert_eq!(
            execute(&mut service, request()).await.unwrap().status(),
            status
        );
        assert_eq!(inner_calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn custom_failure_handlers_receive_request_and_original_failure() {
    for outcome in 1..=3 {
        let mut service = SecurityLayer::new(
            Authenticator { outcome: 0 },
            Arc::new(Authorizer {
                identity: None,
                outcome,
                calls: Arc::new(AtomicUsize::new(0)),
            }),
        )
        .authentication_entry_point(|request: &Parts| {
            assert_eq!(request.uri.path(), "/notes");
            assert_eq!(request.headers["x-auth"], "checked");
            async { test_response(StatusCode::FOUND, "") }
        })
        .failure_handler(
            move |request: &Parts, failure: AuthorizationFailure<io::Error>| {
                let response = {
                    assert_eq!(request.headers["x-auth"], "checked");
                    match failure {
                        AuthorizationFailure::Denied(AuthorizationDenial::InsufficientPermissions) => {
                            assert_eq!(outcome, 2)
                        }
                        AuthorizationFailure::Provider(error) => {
                            assert_eq!(outcome, 3);
                            assert_eq!(error.to_string(), "policy store unavailable");
                        }
                        _ => panic!("unexpected failure"),
                    }
                    test_response(StatusCode::IM_A_TEAPOT, "")

                };
                async move {
                    tokio::task::yield_now().await;
                    response
                }
            },
        )
        .layer(Inner {
            ready: false,
            calls: Arc::new(AtomicUsize::new(0)),
            fail: false,
        });
        let expected = if outcome == 1 {
            StatusCode::FOUND
        } else {
            StatusCode::IM_A_TEAPOT
        };
        assert_eq!(
            execute(&mut service, request()).await.unwrap().status(),
            expected
        );
    }
}

#[tokio::test]
async fn supports_composed_and_mapped_authorizers_and_propagates_inner_errors() {
    let authorizer = AllAuthorizationProvider::<String>::builder()
        .with(AuthenticatedAuthorizationProvider::<String>::new())
        .with(
            AuthenticatedAuthorizationProvider::<usize>::new()
                .map(|identity: &String| identity.len()),
        )
        .build()
        .unwrap();
    let mut service =
        SecurityLayer::new(Authenticator { outcome: 1 }, Arc::new(authorizer)).layer(Inner {
            ready: false,
            calls: Arc::new(AtomicUsize::new(0)),
            fail: true,
        });
    assert_eq!(
        execute(&mut service, request())
            .await
            .unwrap_err()
            .to_string(),
        "inner service failed"
    );
}

#[test]
fn applies_to_axum_router() {
    let layer = SecurityLayer::new(
        |_: &Parts| {
            ready(Ok::<_, AuthenticatorError>(
                AuthenticationAttempt::Authenticated("alex".to_owned()),
            ))
        },
        AuthenticatedAuthorizationProvider::<String>::new(),
    );
    let _: axum::Router = axum::Router::new()
        .route("/", axum::routing::get(async || "ok"))
        .route_layer(layer);
}

#[tokio::test]
async fn accepts_shared_authenticator() {
    let authenticator = Arc::new(Authenticator { outcome: 1 });
    let calls = Arc::new(AtomicUsize::new(0));
    let mut service = SecurityLayer::new(
        Arc::clone(&authenticator),
        Arc::new(Authorizer {
            identity: Some("alex"),
            outcome: 0,
            calls: Arc::clone(&calls),
        }),
    )
    .layer(Inner {
        ready: false,
        calls: Arc::clone(&calls),
        fail: false,
    });
    let response = execute(&mut service, request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        "alex:payload"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn providers_clone_without_requiring_clone_identities() {
    struct Identity;
    fn assert_clone<T: Clone>(_: &T) {}
    assert_clone(&AuthenticatedAuthorizationProvider::<Identity>::new());
    assert_clone(
        &tower_http_access_authorizers::authorities::AuthorityAuthorizationProvider::<Identity>::new("read"),
    );
    assert_clone(&AuthenticatedAuthorizationProvider::<usize>::new().map(|_: &Identity| 1));
}

#[tokio::test]
async fn success_handler_runs_after_authorization_and_replaces_default_identity_storage() {
    use tower_http_access_core::security_layer::AuthenticationSuccessHandler;
    use tower_http_access_core::{DefaultSecurityResponseAdapter, authentication::DefaultAuthenticationEntryPoint, authorization::DefaultAuthorizationFailureHandler};

    #[derive(Clone)]
    struct CurrentUser(String);

    let authorization_calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let authorized = Arc::clone(&authorization_calls);
    let handled = Arc::clone(&handler_calls);
    let handler: Arc<dyn AuthenticationSuccessHandler<String>> = Arc::new(
        move |identity: String, parts: &mut Parts| {
            assert_eq!(authorized.load(Ordering::SeqCst), 1);
            assert!(parts.extensions.get::<Authenticated<String>>().is_none());
            handled.fetch_add(1, Ordering::SeqCst);
            parts.extensions.insert(CurrentUser(identity));
            parts.headers.insert("x-current-user", "set".parse().unwrap());
            Box::pin(async { Ok(()) }) as futures_util::future::BoxFuture<'_, Result<(), AuthenticatorError>>
        },
    );
    let layer = SecurityLayer::new(
        Authenticator { outcome: 1 },
        Arc::new(Authorizer {
            identity: Some("alex"),
            outcome: 0,
            calls: authorization_calls,
        }),
    )
    .authentication_success_handler(handler)
    // Other setters must preserve the configured success handler.
    .authentication_entry_point(DefaultAuthenticationEntryPoint)
    .failure_handler(DefaultAuthorizationFailureHandler)
    .response_adapter(DefaultSecurityResponseAdapter);
    let mut service = layer.clone().layer(tower::service_fn(|request: Request| async move {
        assert!(request.extensions().get::<Authenticated<String>>().is_none());
        assert_eq!(request.extensions().get::<CurrentUser>().unwrap().0, "alex");
        assert_eq!(request.headers()["x-current-user"], "set");
        assert_eq!(request.headers()["x-auth"], "checked");
        assert_eq!(request.uri().path(), "/notes");
        assert_eq!(to_bytes(request.into_body(), usize::MAX).await.unwrap(), "payload");
        Ok::<_, io::Error>("allowed".into_response())
    })).clone();
    assert_eq!(execute(&mut service, request()).await.unwrap().status(), StatusCode::OK);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn success_handler_skips_anonymous_requests_and_all_security_rejections() {
    for (authentication, authorization, status) in [
        (0, 0, StatusCode::OK),
        (2, 0, StatusCode::UNAUTHORIZED),
        (1, 1, StatusCode::UNAUTHORIZED),
        (1, 2, StatusCode::FORBIDDEN),
        (1, 3, StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let mut service = SecurityLayer::new(
            Authenticator { outcome: authentication },
            Arc::new(Authorizer {
                identity: if authentication == 1 { Some("alex") } else { None },
                outcome: authorization,
                calls: Arc::new(AtomicUsize::new(0)),
            }),
        )
        .authentication_success_handler(|_: String, _: &mut Parts| async {
            panic!("success handler must only run for allowed authenticated requests");
            #[allow(unreachable_code)]
            Ok(())
        })
        .layer(Inner {
            ready: false,
            calls: Arc::new(AtomicUsize::new(0)),
            fail: false,
        });
        assert_eq!(execute(&mut service, request()).await.unwrap().status(), status);
    }
}

#[derive(Clone)]
struct AsyncSuccessHook(bool);
impl tower_http_access_core::security_layer::AuthenticationSuccessHandler<String> for AsyncSuccessHook {
    fn on_success<'a>(&'a self, identity: String, parts: &'a mut Parts)
        -> futures_util::future::BoxFuture<'a, Result<(), AuthenticatorError>> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            if self.0 {
                return Err(AuthenticatorError::internal(std::io::Error::other("session save failed")));
            }
            parts.extensions.insert(Authenticated(identity));
            Ok(())
        })
    }
}

#[tokio::test]
async fn async_success_hook_is_awaited_and_failure_skips_inner_service() {
    for fail in [false, true] {
        let mut service = SecurityLayer::authenticated(Authenticator { outcome: 1 })
            .authentication_success_handler(AsyncSuccessHook(fail))
            .layer(tower::service_fn(move |request: Request| async move {
                assert!(!fail, "failed hook must not call inner service");
                assert_eq!(request.extensions().get::<Authenticated<String>>().unwrap().0, "alex");
                Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
            }));
        let response = execute(&mut service, request()).await.unwrap();
        assert_eq!(response.status(), if fail { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::OK });
    }
}
