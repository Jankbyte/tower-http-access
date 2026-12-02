#![cfg(all(feature = "axum", feature = "authorizers"))]

use http::{Request, StatusCode};
use http_request_matcher::PathPatternRequestMatcher;
use tower::ServiceExt;
use tower_request_chain::RequestChainLayer;
fn matcher(path: &str) -> PathPatternRequestMatcher {
    PathPatternRequestMatcher::new(path).unwrap()
}

#[tokio::test]
async fn different_identity_types_work_with_axum_and_service_builder() {
    use axum::{Router, body::Body, routing::get};
    use tower_http_access_core::authentication::Authenticated;
    use tower_http_access_core::authentication::AuthenticationAttempt;
    use tower_http_access_core::authentication::AuthenticatorError;
    use tower_http_access_core::authorization::AuthenticatedAuthorizationProvider;
    use tower_http_access_core::security_layer::SecurityLayer;
    let strings = |_: &http::request::Parts| async {
        Ok::<_, AuthenticatorError>(AuthenticationAttempt::Authenticated("alice".to_owned()))
    };
    let numbers = |_: &http::request::Parts| async {
        Ok::<_, AuthenticatorError>(AuthenticationAttempt::Authenticated(42_u32))
    };
    let layer = RequestChainLayer::builder()
        .chain(
            matcher("/string"),
            SecurityLayer::new(strings, AuthenticatedAuthorizationProvider::<String>::new()),
        )
        .chain(
            matcher("/number"),
            tower::ServiceBuilder::new().layer(SecurityLayer::new(
                numbers,
                AuthenticatedAuthorizationProvider::<u32>::new(),
            )),
        )
        .fallback_deny()
        .build()
        .unwrap();
    let app: Router = Router::new()
        .route(
            "/string",
            get(|Authenticated(name): Authenticated<String>| async move { name }),
        )
        .route(
            "/number",
            get(|Authenticated(id): Authenticated<u32>| async move { id.to_string() }),
        )
        .layer(layer);
    for (path, expected) in [("/string", "alice"), ("/number", "42")] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap(),
            expected
        );
    }
}
