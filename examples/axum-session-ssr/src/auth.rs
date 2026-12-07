use crate::SessionIdentity;
use axum::{extract::Extension, response::Html};
use tower_http_access_core::authentication::Authenticated;
use tower_http_access_session::csrf::CsrfToken;

pub(crate) const ME_PAGE_PATH: &str = "/me";

pub async fn get_authenticated(
    Authenticated(data): Authenticated<SessionIdentity>,
    Extension(csrf): Extension<CsrfToken>,
) -> Html<String> {
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Me</title></head>
<body>
    <h1>Authenticated</h1>
    <p>Username: {username}</p>
    <form method="post" action="{logout_path}">
        <input type="hidden" name="{csrf_name}" value="{csrf_value}">
        <button type="submit">Logout</button>
    </form>
</body>
</html>"#,
        logout_path = crate::login::LOGOUT_PATH,
        username = data.username,
        csrf_name = csrf.parameter_name,
        csrf_value = csrf.token,
    ))
}
