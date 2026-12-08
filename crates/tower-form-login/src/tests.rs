use super::*;
use crate::RedirectFormLoginHandler;
use http::{Method, request::Parts};
use http_body_util::Full;
use std::sync::Arc;
use tower::ServiceExt;

#[derive(Clone)]
struct Provider;
impl UsernamePasswordAuthenticationProvider for Provider {
    type Authentication = String;
    type Error = std::io::Error;
    fn authenticate<'a>(
        &'a self,
        credentials: &'a Credentials,
    ) -> BoxFuture<'a, Result<Option<String>, Self::Error>> {
        Box::pin(async move {
            if credentials.username == "backend" {
                return Err(std::io::Error::other("backend unavailable"));
            }
            Ok(
                (credentials.username == "alice" && credentials.password == "p+ss word")
                    .then(|| credentials.username.clone()),
            )
        })
    }
}

fn request(method: Method, path: &str, body: &'static str) -> Request<Full<Bytes>> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=UTF-8",
        )
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap()
}

async fn run<P, H, F>(
    service: FormLoginService<P, H, F>,
    request: Request<Full<Bytes>>,
) -> Response<Bytes>
where
    P: UsernamePasswordAuthenticationProvider + Clone + Send + Sync + 'static,
    P::Authentication: Send + 'static,
    P::Error: Send + Sync + 'static,
    H: SuccessHandler<P::Authentication> + Clone + 'static,
    F: FailureHandler + Clone + 'static,
{
    let response = service.oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
}

#[tokio::test]
async fn configured_login_decodes_fields_and_invokes_success() {
    let service = FormLoginService::new(Provider)
        .username_parameter("user")
        .password_parameter("pass")
        .on_success(|parts: Parts, identity: String| async move {
            assert_eq!(parts.uri.path(), "/ui/login");
            assert_eq!(identity, "alice");
            Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(header::LOCATION, "/ui")
                .body(Bytes::new())
                .unwrap()
        });
    let response = run(
        service,
        request(
            Method::PUT,
            "/ui/login?next=home",
            "user=alice&pass=p%2Bss+word",
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/ui");
}

#[tokio::test]
async fn failures_are_distinguished_and_customizable() {
    for (body, status) in [
        ("username=alice&password=wrong", StatusCode::UNAUTHORIZED),
        (
            "username=backend&password=x",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        ("username=alice", StatusCode::BAD_REQUEST),
        (
            "username=alice&username=bob&password=x",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            run(
                FormLoginService::new(Provider),
                request(Method::POST, "/login", body)
            )
            .await
            .status(),
            status
        );
    }
    let service = FormLoginService::new(Provider).on_failure(|_, error| async move {
        assert!(matches!(error, FormLoginError::InvalidCredentials));
        Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, "/login?error")
            .body(Bytes::new())
            .unwrap()
    });
    assert_eq!(
        run(
            service,
            request(Method::POST, "/login", "username=alice&password=wrong")
        )
        .await
        .headers()[header::LOCATION],
        "/login?error"
    );
}

#[tokio::test]
async fn custom_failure_handler_receives_boxed_backend_error() {
    let service =
        FormLoginService::new(Provider).on_failure(|_: Parts, error: FormLoginError| async move {
            use std::error::Error;

            assert!(matches!(&error, FormLoginError::Backend(_)));
            assert_eq!(error.source().unwrap().to_string(), "backend unavailable");
            response(StatusCode::SERVICE_UNAVAILABLE)
        });
    let result = run(
        service,
        request(Method::POST, "/login", "username=backend&password=x"),
    )
    .await;
    assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn rejects_oversized_body_and_wrong_content_type() {
    assert_eq!(
        run(
            FormLoginService::new(Provider).body_limit(4),
            request(Method::POST, "/login", "username=alice")
        )
        .await
        .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let mut req = request(Method::POST, "/login", "username=alice");
    req.headers_mut().remove(header::CONTENT_TYPE);
    assert_eq!(
        run(FormLoginService::new(Provider), req).await.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
}

#[derive(Clone)]
struct RedirectSuccess {
    location: String,
}

impl SuccessHandler<String> for RedirectSuccess {
    fn on_success(&self, _: Parts, identity: String) -> BoxFuture<'_, Response<Bytes>> {
        Box::pin(async move {
            assert_eq!(identity, "alice");
            Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(header::LOCATION, &self.location)
                .body(Bytes::new())
                .unwrap()
        })
    }
}

#[derive(Clone)]
struct RejectFailure;

impl FailureHandler for RejectFailure {
    fn on_failure(&self, _: Parts, error: FormLoginError) -> BoxFuture<'_, Response<Bytes>> {
        Box::pin(async move {
            assert!(matches!(error, FormLoginError::InvalidCredentials));
            response(StatusCode::FORBIDDEN)
        })
    }
}

#[tokio::test]
async fn accepts_custom_handler_types() {
    let service = FormLoginService::new(Provider)
        .on_success(RedirectSuccess {
            location: "/welcome".into(),
        })
        .on_failure(RejectFailure);
    let success = run(
        service.clone(),
        request(
            Method::POST,
            "/login",
            "username=alice&password=p%2Bss+word",
        ),
    )
    .await;
    assert_eq!(success.status(), StatusCode::SEE_OTHER);
    assert_eq!(success.headers()[header::LOCATION], "/welcome");
    let failure = run(
        service,
        request(Method::POST, "/login", "username=alice&password=wrong"),
    )
    .await;
    assert_eq!(failure.status(), StatusCode::FORBIDDEN);
}

#[test]
fn redirect_handler_validates_configured_path() {
    for path in [
        "",
        "private",
        "//example.com",
        "https://example.com",
        "/\\example.com",
        "/private#fragment",
        "/private\r\nlocation: evil",
    ] {
        assert!(RedirectFormLoginHandler::new(path).is_err(), "{path:?}");
    }
    assert!(RedirectFormLoginHandler::new("/").is_ok());
    assert!(RedirectFormLoginHandler::new("/login?error=true").is_ok());
}

#[tokio::test]
async fn shared_trait_objects_support_non_clone_components() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct SharedProvider;
    impl UsernamePasswordAuthenticationProvider for SharedProvider {
        type Authentication = String;
        type Error = std::io::Error;
        fn authenticate<'a>(
            &'a self,
            credentials: &'a Credentials,
        ) -> BoxFuture<'a, Result<Option<String>, Self::Error>> {
            Provider.authenticate(credentials)
        }
    }
    struct Handlers(AtomicUsize);
    impl SuccessHandler<String> for Handlers {
        fn on_success(&self, _: Parts, user: String) -> BoxFuture<'_, Response<Bytes>> {
            Box::pin(async move {
                assert_eq!(user, "alice");
                self.0.fetch_add(1, Ordering::SeqCst);
                response(StatusCode::NO_CONTENT)
            })
        }
    }
    impl FailureHandler for Handlers {
        fn on_failure(&self, _: Parts, error: FormLoginError) -> BoxFuture<'_, Response<Bytes>> {
            Box::pin(async move {
                assert!(matches!(error, FormLoginError::InvalidCredentials));
                self.0.fetch_add(1, Ordering::SeqCst);
                response(StatusCode::FORBIDDEN)
            })
        }
    }
    let provider: Arc<
        dyn UsernamePasswordAuthenticationProvider<Authentication = String, Error = std::io::Error>
            + Send
            + Sync,
    > = Arc::new(SharedProvider);
    let handlers = Arc::new(Handlers(AtomicUsize::new(0)));
    let success: Arc<dyn SuccessHandler<String>> = handlers.clone();
    let failure: Arc<dyn FailureHandler> = handlers.clone();
    let service = FormLoginService::new(provider)
        .on_success(success)
        .on_failure(failure);
    assert_eq!(
        run(
            service.clone(),
            request(
                Method::POST,
                "/shared-login",
                "username=alice&password=p%2Bss+word"
            )
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        run(
            service,
            request(
                Method::POST,
                "/shared-login",
                "username=alice&password=wrong"
            )
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(handlers.0.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn builtin_success_handlers_return_ok_or_redirect() {
    let body = "username=alice&password=p%2Bss+word";
    let result = run(
        FormLoginService::new(Provider).on_success(DefaultSuccessHandler),
        request(Method::POST, "/login", body),
    )
    .await;
    assert_eq!(result.status(), StatusCode::OK);
    assert!(result.body().is_empty());
    assert!(!result.headers().contains_key(header::LOCATION));

    let result = run(
        FormLoginService::new(Provider)
            .on_success(RedirectFormLoginHandler::new("/private?welcome=true").unwrap()),
        request(Method::POST, "/login", body),
    )
    .await;
    assert_eq!(result.status(), StatusCode::SEE_OTHER);
    assert_eq!(result.headers()[header::LOCATION], "/private?welcome=true");
    assert!(result.body().is_empty());
}

#[tokio::test]
async fn redirect_failure_and_combined_handlers_work_with_form_login() {
    for body in [
        "username=alice&password=wrong",
        "username=backend&password=anything",
        "username=alice",
    ] {
        let result = run(
            FormLoginService::new(Provider)
                .on_failure(RedirectFormLoginHandler::new("/login?error=true").unwrap()),
            request(Method::POST, "/login", body),
        )
        .await;
        assert_eq!(result.status(), StatusCode::SEE_OTHER);
        assert_eq!(result.headers()[header::LOCATION], "/login?error=true");
        assert!(result.body().is_empty());
    }

    let handler = RedirectFormLoginHandler::new("/result?source=login").unwrap();
    for body in [
        "username=alice&password=p%2Bss+word",
        "username=alice&password=wrong",
        "username=backend&password=anything",
        "username=alice",
    ] {
        let result = run(
            FormLoginService::new(Provider)
                .on_success(handler.clone())
                .on_failure(handler.clone()),
            request(Method::POST, "/login", body),
        )
        .await;
        assert_eq!(result.status(), StatusCode::SEE_OTHER);
        assert_eq!(result.headers()[header::LOCATION], "/result?source=login");
        assert!(result.body().is_empty());
    }
}

#[tokio::test]
async fn remember_checkbox_accepts_on_and_explicit_booleans() {
    for body in [
        "username=alice&password=p%2Bss+word",
        "username=alice&password=p%2Bss+word&rememberme=on",
        "username=alice&password=p%2Bss+word&rememberme=true",
        "username=alice&password=p%2Bss+word&rememberme=false",
    ] {
        let response = run(
            FormLoginService::new(Provider),
            request(Method::POST, "/login", body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn remember_duplicates_and_invalid_values_are_rejected_before_authentication() {
    for body in [
        "username=backend&password=x&rememberme=true&rememberme=false",
        "username=backend&password=x&rememberme=on&rememberme=on",
        "username=backend&password=x&rememberme=",
        "username=backend&password=x&rememberme=yes",
    ] {
        // Provider returns a backend error if invoked for this username.
        let response = run(
            FormLoginService::new(Provider),
            request(Method::POST, "/login", body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    let response = run(
        FormLoginService::new(Provider).remember_parameter("remember"),
        request(
            Method::POST,
            "/login",
            "username=backend&password=x&remember=on&remember=false",
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn endpoint_is_ready_and_processes_requests_without_path_or_method_matching() {
    let mut service = FormLoginService::new(Provider);
    for (method, path) in [(Method::POST, "/custom-login"), (Method::PUT, "/other")] {
        let response = ServiceExt::<Request<Full<Bytes>>>::ready(&mut service)
            .await
            .unwrap()
            .call(request(method, path, "username=alice&password=p%2Bss+word"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn axum_routes_login_service_by_path_and_method() {
    use axum::{Router, routing::post_service};
    let app = Router::new().route(
        "/custom-login",
        post_service(FormLoginService::new(Provider)),
    );
    for (method, path, body, expected) in [
        (
            Method::GET,
            "/custom-login",
            "",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (Method::POST, "/login", "", StatusCode::NOT_FOUND),
        (
            Method::POST,
            "/custom-login",
            "username=alice&password=p%2Bss+word",
            StatusCode::OK,
        ),
        (
            Method::POST,
            "/custom-login",
            "username=alice&password=wrong",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(request(method, path, body))
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}
