//! Framework-independent form login endpoint.

use super::{
    DefaultFailureHandler, DefaultSuccessHandler, FailureHandler, FormLoginError, SuccessHandler,
    remember_me::{NullRememberMeService, RememberMeService},
};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use std::{
    convert::Infallible,
    sync::Arc,
    task::{Context, Poll},
};
use tower_service::Service;
use user_password_auth::{Credentials, UsernamePasswordAuthenticationProvider};

/// Authenticates form submissions as a standalone endpoint service.
///
/// Defaults: fields `username`, `password`, and `rememberme`, with a 16 KiB body limit.
/// Success returns 200; invalid credentials return 401. Callbacks may persist an identity
/// and return redirects or custom responses. Every request is processed: configure the path
/// and POST method in your router. Responses use [`Full<Bytes>`] and service errors are infallible.
/// Place session and CSRF middleware outside this service so they run before authentication.
/// Provider and handler types must implement `Clone`; use `Arc` for shared components.
///
/// ```
/// use user_password_auth::UsernamePasswordAuthenticationProvider;
/// use tower_form_login::{FormLoginService, RedirectFormLoginHandler};
///
/// fn configure<P: UsernamePasswordAuthenticationProvider>(provider: P) {
///     let service = FormLoginService::new(provider)
///         .username_parameter("username")
///         .password_parameter("password")
///         .on_success(RedirectFormLoginHandler::new("/ui").unwrap())
///         .on_failure(RedirectFormLoginHandler::new("/login?error=true").unwrap());
///     // Mount with your router's POST service routing, e.g. Axum's post_service(service).
/// }
/// ```
pub struct FormLoginService<
    P: UsernamePasswordAuthenticationProvider,
    H = DefaultSuccessHandler,
    F = DefaultFailureHandler,
    RemSer = NullRememberMeService<<P as UsernamePasswordAuthenticationProvider>::Authentication>,
> {
    provider: P,
    username_field: Arc<str>,
    password_field: Arc<str>,
    remember_field: Arc<str>,
    body_limit: usize,
    success: H,
    failure: F,
    remember_service: RemSer,
}

impl<P: UsernamePasswordAuthenticationProvider + Clone, H: Clone, F: Clone, RemSer: Clone> Clone
    for FormLoginService<P, H, F, RemSer>
{
    fn clone(&self) -> Self {
        Self {
            provider: self.provider.clone(),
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

impl<P: UsernamePasswordAuthenticationProvider> FormLoginService<P> {
    pub fn new(provider: P) -> Self {
        Self {
            provider,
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

impl<P: UsernamePasswordAuthenticationProvider, H, F, RemSer> FormLoginService<P, H, F, RemSer> {
    /// Configure the service saved after successful authentication with remember-me selected.
    ///
    /// The service will be executed with authentication is success AND remember me parameter was ON.
    pub fn remember_service<N: RememberMeService>(
        self,
        service: N,
    ) -> FormLoginService<P, H, F, N> {
        FormLoginService {
            provider: self.provider,
            username_field: self.username_field,
            password_field: self.password_field,
            remember_field: self.remember_field,
            body_limit: self.body_limit,
            success: self.success,
            failure: self.failure,
            remember_service: service,
        }
    }

    /// Set expected name of parameter that will contains username in form params.
    ///
    /// By default - `username`.
    pub fn username_parameter(mut self, name: impl Into<Arc<str>>) -> Self {
        self.username_field = name.into();
        self
    }

    /// Set expected name of remember me checkbox parameter that will be sent from form params.
    ///
    /// By default - `rememberme`.
    pub fn remember_parameter(mut self, name: impl Into<Arc<str>>) -> Self {
        self.remember_field = name.into();
        self
    }

    /// Set expected name of parameter that will contains password in form params.
    ///
    /// By default - `password`.
    pub fn password_parameter(mut self, name: impl Into<Arc<str>>) -> Self {
        self.password_field = name.into();
        self
    }

    pub fn body_limit(mut self, bytes: usize) -> Self {
        self.body_limit = bytes;
        self
    }

    /// Set success callback that executes when authentication is success.
    /// By default - [`DefaultSuccessHandler`].
    pub fn on_success<N>(self, handler: N) -> FormLoginService<P, N, F, RemSer>
    where
        P: UsernamePasswordAuthenticationProvider,
        N: SuccessHandler<P::Authentication>,
    {
        FormLoginService {
            provider: self.provider,
            username_field: self.username_field,
            password_field: self.password_field,
            remember_field: self.remember_field,
            body_limit: self.body_limit,
            success: handler,
            failure: self.failure,
            remember_service: self.remember_service,
        }
    }

    /// Set failure callback that will be executed when authentication is failed by some reasons.
    /// By default - [`DefaultFailureHandler`].
    pub fn on_failure<N>(self, handler: N) -> FormLoginService<P, H, N, RemSer>
    where
        P: UsernamePasswordAuthenticationProvider,
        N: FailureHandler,
    {
        FormLoginService {
            provider: self.provider,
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

impl<P, H, F, B, RemSer> Service<Request<B>> for FormLoginService<P, H, F, RemSer>
where
    P: UsernamePasswordAuthenticationProvider + Clone + Send + Sync + 'static,
    P::Authentication: Send + 'static,
    P::Error: Send + Sync + 'static,
    H: SuccessHandler<P::Authentication> + Clone + 'static,
    F: FailureHandler + Clone + 'static,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
    RemSer: RememberMeService<Authentication = P::Authentication> + Clone + 'static,
    RemSer::Error: Send + Sync + 'static,
{
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let (parts, body) = request.into_parts();
        let provider = self.provider.clone();
        let success = self.success.clone();
        let failure = self.failure.clone();
        let username_field = Arc::clone(&self.username_field);
        let password_field = Arc::clone(&self.password_field);
        let remember_field = Arc::clone(&self.remember_field);
        let remember_service = self.remember_service.clone();
        let body_limit = self.body_limit;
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
            Ok(response.map(Full::new))
        })
    }
}

pub(super) fn response(status: StatusCode) -> Response<Bytes> {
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
            let service = FormLoginService::new(Provider).remember_service(Remember {
                calls: counter.clone(),
                fail,
            });
            let response = service
                .oneshot(
                    Request::builder()
                        .method(http::Method::POST)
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
