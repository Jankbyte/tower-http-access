//! Framework-independent form login middleware.

use super::{
    DefaultFailureHandler, DefaultSuccessHandler, FailureHandler, FormLoginError, SuccessHandler,
    remember_me::{NullRememberMeService, RememberMeService},
};
use ::tower_layer::Layer;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use http_request_matcher::PathPatternRequestMatcher;
use http_request_matcher::RequestMatcher;
use std::{
    sync::Arc,
    task::{Context, Poll},
};
use tower_http_access_core::SecurityResponse;
use tower_service::Service;
use user_password_auth::{Credentials, UsernamePasswordAuthenticationProvider};

/// Intercepts a configured form submission and authenticates its credentials.
///
/// Defaults: `POST /login`, fields `username` and `password`, and a 16 KiB body limit.
/// Success returns 200; invalid credentials return 401. Callbacks may instead persist
/// an identity and return redirects or custom responses. Place session middleware
/// outside this layer if callbacks access a session through request extensions.
/// This layer does not provide CSRF protection; configure it before this layer.
/// Nonmatching requests pass through without reading their bodies.
/// Provider, matcher, and handler types must implement `Clone` to apply the layer.
/// Wrap values in `Arc` when they should be shared instead of cloned.
///
/// ```
/// use bytes::Bytes;
/// use http::{Method, Response, StatusCode, request::Parts};
/// use user_password_auth::UsernamePasswordAuthenticationProvider;
/// use http_request_matcher::PathPatternRequestMatcher;
/// use tower_http_access_form_login::FormLoginLayer;
///
/// fn configure<P: UsernamePasswordAuthenticationProvider>(provider: P) {
///     let layer = FormLoginLayer::new(provider)
///         .request_matcher(
///             PathPatternRequestMatcher::new("/ui/login").unwrap()
///                 .with_method(Method::POST),
///         )
///         .username_parameter("username")
///         .password_parameter("password")
///         .on_success(|parts: Parts, identity: P::Authentication| async move {
///             // Persist identity here, using the session in parts.extensions.
///             // Rotate the session ID before establishing the login.
///             Response::builder()
///                 .status(StatusCode::SEE_OTHER)
///                 .header("location", "/ui")
///                 .body(Bytes::new()).unwrap()
///         })
///         .on_failure(|parts: Parts, error: tower_http_access_form_login::FormLoginError| async move {
///             // Inspect error to distinguish invalid credentials from backend failure.
///             Response::builder()
///                 .status(StatusCode::UNAUTHORIZED)
///                 .body(Bytes::from_static(b"Login failed")).unwrap()
///         });
/// }
/// ```
pub struct FormLoginLayer<
    P: UsernamePasswordAuthenticationProvider,
    M = PathPatternRequestMatcher,
    H = DefaultSuccessHandler,
    F = DefaultFailureHandler,
    RemSer = NullRememberMeService<<P as UsernamePasswordAuthenticationProvider>::Authentication>,
> {
    provider: P,
    request_matcher: M,
    username_field: Arc<str>,
    password_field: Arc<str>,
    remember_field: Arc<str>,
    body_limit: usize,
    success: H,
    failure: F,
    remember_service: RemSer,
}

impl<P: UsernamePasswordAuthenticationProvider + Clone, M: Clone, H: Clone, F: Clone, RemSer: Clone>
    Clone for FormLoginLayer<P, M, H, F, RemSer>
{
    fn clone(&self) -> Self {
        Self {
            provider: self.provider.clone(),
            request_matcher: self.request_matcher.clone(),
            username_field: self.username_field.clone(),
            password_field: self.password_field.clone(),
            remember_field: self.remember_field.clone(),
            body_limit: self.body_limit,
            success: self.success.clone(),
            failure: self.failure.clone(),
            remember_service: self.remember_service.clone(),
        }
    }
}

impl<P: UsernamePasswordAuthenticationProvider> FormLoginLayer<P> {
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            request_matcher: PathPatternRequestMatcher::new("/login")
                .expect("the default login path is valid")
                .with_method(Method::POST),
            username_field: "username".into(),
            password_field: "password".into(),
            remember_field: "rememberme".into(),
            body_limit: 16 * 1024,
            success: DefaultSuccessHandler,
            failure: DefaultFailureHandler,
            remember_service: NullRememberMeService::default(),
        }
    }
}

impl<P: UsernamePasswordAuthenticationProvider, M, H, F, RemSer>
    FormLoginLayer<P, M, H, F, RemSer>
{
    /// Select which requests this layer processes. Nonmatching bodies are untouched.
    pub fn request_matcher<N: RequestMatcher>(
        self,
        matcher: N,
    ) -> FormLoginLayer<P, N, H, F, RemSer> {
        FormLoginLayer {
            provider: self.provider,
            request_matcher: matcher,
            username_field: self.username_field,
            password_field: self.password_field,
            remember_field: self.remember_field,
            body_limit: self.body_limit,
            success: self.success,
            failure: self.failure,
            remember_service: self.remember_service,
        }
    }

    /// Configure the service saved after successful authentication with remember-me selected.
    pub fn remember_service<N: RememberMeService>(
        self,
        service: N,
    ) -> FormLoginLayer<P, M, H, F, N> {
        FormLoginLayer {
            provider: self.provider,
            request_matcher: self.request_matcher,
            username_field: self.username_field,
            password_field: self.password_field,
            remember_field: self.remember_field,
            body_limit: self.body_limit,
            success: self.success,
            failure: self.failure,
            remember_service: service,
        }
    }

    pub fn username_parameter(mut self, name: impl Into<Arc<str>>) -> Self {
        self.username_field = name.into();
        self
    }

    pub fn remember_parameter(mut self, name: impl Into<Arc<str>>) -> Self {
        self.remember_field = name.into();
        self
    }

    pub fn password_parameter(mut self, name: impl Into<Arc<str>>) -> Self {
        self.password_field = name.into();
        self
    }

    pub fn body_limit(mut self, bytes: usize) -> Self {
        self.body_limit = bytes;
        self
    }

    /// Handle successful login. The callback owns persistence and the response.
    pub fn on_success<N>(self, handler: N) -> FormLoginLayer<P, M, N, F, RemSer>
    where
        P: UsernamePasswordAuthenticationProvider,
        N: SuccessHandler<P::Authentication>,
    {
        FormLoginLayer {
            provider: self.provider,
            request_matcher: self.request_matcher,
            username_field: self.username_field,
            password_field: self.password_field,
            remember_field: self.remember_field,
            body_limit: self.body_limit,
            success: handler,
            failure: self.failure,
            remember_service: self.remember_service,
        }
    }

    /// Handle invalid submissions, invalid credentials, and backend errors.
    pub fn on_failure<N>(self, handler: N) -> FormLoginLayer<P, M, H, N, RemSer>
    where
        P: UsernamePasswordAuthenticationProvider,
        N: FailureHandler,
    {
        FormLoginLayer {
            provider: self.provider,
            request_matcher: self.request_matcher,
            username_field: self.username_field,
            password_field: self.password_field,
            remember_field: self.remember_field,
            body_limit: self.body_limit,
            success: self.success,
            failure: handler,
            remember_service: self.remember_service,
        }
    }
}

impl<
    S,
    P: UsernamePasswordAuthenticationProvider + Clone,
    M: Clone,
    H: Clone,
    F: Clone,
    RemSer: Clone,
> Layer<S> for FormLoginLayer<P, M, H, F, RemSer>
{
    type Service = FormLoginService<S, P, M, H, F, RemSer>;
    fn layer(&self, inner: S) -> Self::Service {
        FormLoginService {
            inner,
            config: self.clone(),
        }
    }
}

/// Service produced by [`FormLoginLayer`].
pub struct FormLoginService<
    S,
    P: UsernamePasswordAuthenticationProvider,
    M = PathPatternRequestMatcher,
    H = DefaultSuccessHandler,
    F = DefaultFailureHandler,
    RemSer = NullRememberMeService<<P as UsernamePasswordAuthenticationProvider>::Authentication>,
> {
    inner: S,
    config: FormLoginLayer<P, M, H, F, RemSer>,
}

impl<
    S: Clone,
    P: UsernamePasswordAuthenticationProvider + Clone,
    M: Clone,
    H: Clone,
    F: Clone,
    RemSer: Clone,
> Clone for FormLoginService<S, P, M, H, F, RemSer>
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            config: self.config.clone(),
        }
    }
}

impl<S, P, M, H, F, B, R, RemSer> Service<Request<B>> for FormLoginService<S, P, M, H, F, RemSer>
where
    S: Service<Request<B>, Response = Response<R>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    P: UsernamePasswordAuthenticationProvider + Clone + Send + Sync + 'static,
    P::Authentication: Send + 'static,
    P::Error: Send + Sync + 'static,
    M: RequestMatcher + Clone + 'static,
    H: SuccessHandler<P::Authentication> + Clone + 'static,
    F: FailureHandler + Clone + 'static,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
    R: From<Bytes> + 'static,
    RemSer: RememberMeService<Authentication = P::Authentication> + Clone + 'static,
    RemSer::Error: Send + Sync + 'static,
{
    type Response = Response<R>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let (parts, body) = request.into_parts();
        if !self.config.request_matcher.matches(&parts) {
            return Box::pin(self.inner.call(Request::from_parts(parts, body)));
        }
        let provider = self.config.provider.clone();
        let success = self.config.success.clone();
        let failure = self.config.failure.clone();
        let username_field = Arc::clone(&self.config.username_field);
        let password_field = Arc::clone(&self.config.password_field);
        let remember_field = Arc::clone(&self.config.remember_field);
        let remember_service = self.config.remember_service.clone();
        let body_limit = self.config.body_limit;
        Box::pin(async move {
            let result = async {
                let content_type = parts
                    .headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.split(';').next());
                if !content_type.is_some_and(|value| {
                    value
                        .trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                }) {
                    return Err(FormLoginError::UnsupportedMediaType);
                }
                let collected =
                    Limited::new(body, body_limit)
                        .collect()
                        .await
                        .map_err(|error| {
                            if error.is::<http_body_util::LengthLimitError>() {
                                FormLoginError::BodyTooLarge
                            } else {
                                FormLoginError::BodyRead
                            }
                        })?;
                let fields: Vec<(String, String)> =
                    serde_urlencoded::from_bytes(&collected.to_bytes())
                        .map_err(|_| FormLoginError::InvalidForm)?;
                let extract_field = |name: &str| {
                    let mut values = fields.iter().filter(|(key, _)| key == name);
                    let value = values.next().ok_or(FormLoginError::InvalidForm)?.1.clone();
                    if values.next().is_some() {
                        return Err(FormLoginError::InvalidForm);
                    }
                    Ok(value)
                };
                let credentials = Credentials {
                    username: extract_field(&username_field)?,
                    password: extract_field(&password_field)?,
                };
                #[cfg(feature = "tracing")]
                tracing::trace!(username = %credentials.username, "trying authenticate user");

                let mut remember_values = fields
                    .iter()
                    .filter(|(key, _)| key == remember_field.as_ref());
                let remember = match remember_values.next().map(|(_, value)| value.as_str()) {
                    None | Some("false") => false,
                    Some("true" | "on") => true,
                    Some(_) => return Err(FormLoginError::InvalidForm),
                };
                if remember_values.next().is_some() {
                    return Err(FormLoginError::InvalidForm);
                }

                let identity = provider
                    .authenticate(&credentials)
                    .await
                    .map_err(|error| FormLoginError::Backend(Box::new(error)))?
                    .ok_or(FormLoginError::InvalidCredentials)?;
                if remember {
                    remember_service
                        .save(&parts, &identity)
                        .await
                        .map_err(|error| FormLoginError::Backend(Box::new(error)))?;
                }
                Ok(identity)
            }
            .await;
            let response = match result {
                Ok(identity) => {
                    #[cfg(feature = "tracing")]
                    tracing::trace!("success authenticated");
                    success.on_success(parts, identity).await
                }
                Err(error) => {
                    #[cfg(feature = "tracing")]
                    tracing::warn!(error = %error, "authentication failed");

                    failure.on_failure(parts, error).await
                }
            };
            Ok(response.map(R::from))
        })
    }
}

pub(super) fn response(status: StatusCode) -> SecurityResponse {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = status;
    response
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
mod remember_service_tests {
    use super::*;
    use http::request::Parts;
    use http_body_util::Full;
    use std::{
        convert::Infallible,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tower::ServiceExt;

    #[derive(Clone)]
    struct Provider;
    impl UsernamePasswordAuthenticationProvider for Provider {
        type Authentication = String;
        type Error = Infallible;
        fn authenticate<'a>(
            &'a self,
            credentials: &'a Credentials,
        ) -> BoxFuture<'a, Result<Option<String>, Infallible>> {
            Box::pin(async move {
                Ok((credentials.password == "valid").then(|| credentials.username.clone()))
            })
        }
    }
    #[derive(Clone)]
    struct Remember {
        calls: Arc<AtomicUsize>,
        fail: bool,
    }
    impl RememberMeService for Remember {
        type Authentication = String;
        type Error = std::io::Error;
        fn save<'a>(
            &'a self,
            _: &'a Parts,
            identity: &'a String,
        ) -> BoxFuture<'a, Result<(), Self::Error>> {
            Box::pin(async move {
                assert_eq!(identity, "alice");
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.fail {
                    Err(std::io::Error::other("save failed"))
                } else {
                    Ok(())
                }
            })
        }
        fn load<'a>(&'a self, _: &'a Parts) -> BoxFuture<'a, Result<Option<String>, Self::Error>> {
            Box::pin(async { Ok(None) })
        }
    }
    #[tokio::test]
    async fn saves_only_selected_successful_logins_and_propagates_save_failure() {
        for (body, fail, expected, calls) in [
            (
                "username=alice&password=valid&rememberme=on",
                false,
                StatusCode::OK,
                1,
            ),
            ("username=alice&password=valid", false, StatusCode::OK, 0),
            (
                "username=alice&password=wrong&rememberme=on",
                false,
                StatusCode::UNAUTHORIZED,
                0,
            ),
            (
                "username=alice&password=valid&rememberme=on",
                true,
                StatusCode::INTERNAL_SERVER_ERROR,
                1,
            ),
        ] {
            let counter = Arc::new(AtomicUsize::new(0));
            let layer = FormLoginLayer::new(Provider).remember_service(Remember {
                calls: counter.clone(),
                fail,
            });
            let service = layer
                .clone()
                .layer(tower::service_fn(|_: Request<Full<Bytes>>| async {
                    Ok::<_, Infallible>(Response::new(Bytes::new()))
                }));
            let response = service
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/login")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Full::new(Bytes::from_static(body.as_bytes())))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            assert_eq!(counter.load(Ordering::SeqCst), calls);
        }
    }
}
