mod auth;
mod authorization_failure;
mod login;
mod public;
mod users;

use auth::{ME_PAGE_PATH, get_authenticated};
use authorization_failure::HtmlAuthorizationFailureHandler;
use axum::http::Method;
use axum::{Router, routing::get, serve};
use login::LOGIN_PAGE_PATH;
use public::{MAIN_PAGE_PATH, main_page};
use std::{error::Error as StdError, sync::Arc};
use tokio::net::TcpListener;
use tower::ServiceBuilder;
use tower_http_access_authorizers::request::RequestAuthorizationProvider;
use tower_http_access_core::{authorization::AuthorizationProvider, security_layer::SecurityLayer};
use tower_http_access_session::{
    SessionRequestAuthenticator, SessionStoredIdentity,
    csrf::{CsrfLayer, HttpSessionCsrfTokenRepository},
    entry_point::RedirectAuthenticationEntryPoint,
};
use tower_sessions::{Expiry, MemoryStore, SessionManagerLayer, cookie::time::Duration};
use user_password_auth::user_detail::UserDetail;
use users::create_up_provider;

const BIND_ADDRESS: &str = "127.0.0.1:3000";
const SESSION_COOKIE_ID: &str = "identity";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn StdError + Send + Sync>> {
    let app = create_app().await?;
    let listener = TcpListener::bind(BIND_ADDRESS).await?;
    serve(listener, app).await?;
    Ok(())
}

async fn create_app() -> Result<Router, Box<dyn StdError + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .init();

    let session_authenticator = Arc::new(
        SessionRequestAuthenticator::new(SessionStoredIdentity::<SessionIdentity>::default())
            .with_session_key(SESSION_COOKIE_ID),
    );

    let security_layer = SecurityLayer::new(session_authenticator, Arc::new(create_authorizer()))
        .authentication_entry_point(RedirectAuthenticationEntryPoint::new(LOGIN_PAGE_PATH)?)
        .failure_handler(HtmlAuthorizationFailureHandler);

    let session_store = MemoryStore::default();
    let session_layer = SessionManagerLayer::new(session_store)
        .with_secure(false)
        .with_name("BROWSERSESSION")
        .with_expiry(Expiry::OnInactivity(Duration::minutes(1)))
        .with_always_save(true);

    let users = vec![UserDetail::new("crab", "crab123", vec![])];
    let concurrency = 5; // process hashing in max 5 threads
    let provider = create_up_provider(concurrency, users).await;
    let login_router = login::router(provider)?;

    let csrf_layer = CsrfLayer::new(Arc::new(HttpSessionCsrfTokenRepository::new()));

    let browser_security_stack = ServiceBuilder::new()
        .layer(session_layer)
        .layer(csrf_layer)
        .layer(security_layer);

    let app = Router::new()
        .route(ME_PAGE_PATH, get(get_authenticated))
        .route(MAIN_PAGE_PATH, get(main_page))
        .merge(login_router)
        .layer(browser_security_stack);

    Ok(app)
}

fn create_authorizer() -> impl AuthorizationProvider<Authentication = SessionIdentity, Error: Send>
{
    RequestAuthorizationProvider::builder()
        .method_matchers(Method::POST, LOGIN_PAGE_PATH)
        .anonymous() // do not allow authentication while authenticated
        .method_matchers(Method::GET, LOGIN_PAGE_PATH)
        .permit_all()
        .method_matchers(Method::GET, MAIN_PAGE_PATH)
        .permit_all()
        .method_matchers(Method::GET, "/deny") // just for test "403 Forbidden"
        .deny_all()
        .any_request()
        .authenticated()
        .build()
        .expect("build authorization provider")
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct SessionIdentity {
    username: String,
}
