use super::public::MAIN_PAGE_PATH;
use crate::SESSION_COOKIE_ID;
use crate::SessionIdentity;
use axum::{
    Router,
    extract::{Extension, Query},
    http::StatusCode,
    response::{Html, Redirect},
    routing::method_routing::{get, post},
};
use tower_form_login::{FormLoginService, RedirectFormLoginHandler};
use tower_http_access_core::authentication::Authenticated;
use tower_http_access_session::csrf::CsrfToken;
use tower_http_access_session::tower_sessions::SessionSetSuccessHandler;
use tower_sessions::Session;
use user_password_auth::{UsernamePasswordAuthenticationProvider, user_detail::UserDetail};

pub(crate) const LOGIN_PAGE_PATH: &str = "/auth/login";
pub(crate) const LOGOUT_PATH: &str = "/auth/logout";

pub(crate) fn router<P>(provider: P) -> Result<Router, Box<dyn std::error::Error + Send + Sync>>
where
    P: UsernamePasswordAuthenticationProvider<
            Authentication = UserDetail,
            Error: Send + Sync + 'static,
        > + Clone
        + Send
        + Sync
        + 'static,
{
    let form_login = create_form_login_service(provider)?;
    Ok(Router::new()
        .route(LOGIN_PAGE_PATH, get(login_page).post_service(form_login))
        .route(LOGOUT_PATH, post(logout)))
}

async fn logout(Extension(session): Extension<Session>) -> Result<Redirect, StatusCode> {
    session
        .flush()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Redirect::to(LOGIN_PAGE_PATH))
}

#[derive(serde::Deserialize)]
struct LoginQuery {
    error: Option<String>,
}

async fn login_page(
    Extension(csrf): Extension<CsrfToken>,
    Query(query): Query<LoginQuery>,
    auth: Option<Authenticated<SessionIdentity>>,
) -> Result<Html<String>, Redirect> {
    if auth.is_some() {
        tracing::trace!("still authenticated, redirect");
        return Err(Redirect::to(MAIN_PAGE_PATH));
    }

    let error = if query.error.as_deref() == Some("true") {
        "<p role=\"alert\">Invalid username or password.</p>"
    } else {
        ""
    };
    Ok(Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Login</title></head>
<body>
    <h1>Login</h1>
    {error}
    <form method="post" action="{LOGIN_PAGE_PATH}">
        <input type="hidden" name="{csrf_name}" value="{csrf_value}">
        <label for="username">Username</label>
        <input id="username" name="username" autocomplete="username" required>
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Login</button>
    </form>
</body>
</html>"#,
        csrf_name = csrf.parameter_name,
        csrf_value = csrf.token,
    )))
}

type LoginService<P, R> = FormLoginService<
    P,
    SessionSetSuccessHandler<R, RedirectFormLoginHandler>,
    RedirectFormLoginHandler,
>;

fn create_form_login_service<P>(
    provider: P,
) -> Result<
    LoginService<P, impl Fn(&UserDetail) -> SessionIdentity + Clone + Send + Sync>,
    Box<dyn std::error::Error + Send + Sync>,
>
where
    P: UsernamePasswordAuthenticationProvider<
            Authentication = UserDetail,
            Error: Send + Sync + 'static,
        > + Clone,
{
    let map_identity: fn(&UserDetail) -> SessionIdentity = |identity| SessionIdentity {
        username: identity.username.clone(),
    };
    Ok(FormLoginService::new(provider)
        .on_success(
            SessionSetSuccessHandler::new(map_identity, RedirectFormLoginHandler::new("/")?)
                .with_session_key(SESSION_COOKIE_ID),
        )
        .on_failure(RedirectFormLoginHandler::new(format!(
            "{LOGIN_PAGE_PATH}?error=true"
        ))?))
}
