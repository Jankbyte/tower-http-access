//! Basic example of `BasicAuthenticator` usage.
//!
//! How to use:
//!
//! ```bash
//! cargo run --package tower-http-access-basic --example axum-basic-hello-world
//! # 401
//! curl -v http://localhost:3000/me
//! # 200
//! curl -v -u "alex:alex123" http://localhost:3000/me
//! ```
use axum::{Router, routing::method_routing::get, serve};
use std::{pin::Pin, sync::Arc};
use tokio::net::TcpListener;
use tower_http_access_basic::BasicRequestAuthenticator;
use tower_http_access_core::{
    authentication::Authenticated, authorization::AuthenticatedAuthorizationProvider,
    security_layer::SecurityLayer,
};
use user_password_auth::{Credentials, UsernamePasswordAuthenticationProvider};

const BIND_ADDRESS: &str = "127.0.0.1:3000";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let provider = SimpleProvider::new("alex", "alex123");
    let authenticator = BasicRequestAuthenticator::new(provider);
    let security = SecurityLayer::new_with_entry_point(
        authenticator,
        AuthenticatedAuthorizationProvider::new(),
    );
    let app_router = Router::new()
        .route("/me", get(get_authenticated))
        .layer(security);
    let listener = TcpListener::bind(BIND_ADDRESS).await.unwrap();
    serve(listener, app_router).await?;
    Ok(())
}

async fn get_authenticated(principal: Authenticated<Arc<Principal>>) -> String {
    format!("Hello, {}", principal.as_inner().0)
}

#[derive(Debug, PartialEq)]
struct Principal(String);

#[derive(Clone)]
struct SimpleProvider(Arc<String>, Arc<String>);

impl SimpleProvider {
    fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self(Arc::new(username.into()), Arc::new(password.into()))
    }
}

impl UsernamePasswordAuthenticationProvider for SimpleProvider {
    type Authentication = Arc<Principal>;
    type Error = std::convert::Infallible;

    fn authenticate<'a>(
        &'a self,
        credentials: &'a Credentials,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Self::Authentication>, Self::Error>> + Send + 'a>>
    {
        Box::pin(async {
            if credentials.username == self.0.as_str() && credentials.password == self.1.as_str() {
                Ok(Some(Arc::new(Principal(credentials.username.to_owned()))))
            } else {
                Ok(None)
            }
        })
    }
}
