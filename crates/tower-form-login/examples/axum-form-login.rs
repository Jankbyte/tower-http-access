//! The simple example that demonstrate usage of form login service.
//!
//! ```bash
//! cargo run --example axum-form-login --package tower-form-login
//! curl -v -H "Content-Type: application/x-www-form-urlencoded" --data 'username=alex&password=alex123' -X POST "http://localhost:3000/auth/login"
//! ```
use axum::{Router, routing::method_routing::post_service, serve};
use bytes::Bytes;
use http::{request::Parts, response::Response};
use std::{pin::Pin, sync::Arc};
use tokio::net::TcpListener;
use tower_form_login::FormLoginService;
use user_password_auth::{Credentials, UsernamePasswordAuthenticationProvider};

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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let provider = SimpleProvider::new("alex", "alex123");
    let service =
        FormLoginService::new(provider).on_success(async |_: Parts, auth: Arc<Principal>| {
            let token = generate_token(&auth);
            Response::builder()
                .status(200)
                .body(Bytes::from(token))
                .unwrap()
        });
    let app = Router::new().route("/auth/login", post_service(service));
    let listener = TcpListener::bind("127.0.0.1:3000").await.unwrap();
    serve(listener, app).await?;
    Ok(())
}

fn generate_token(auth: &Principal) -> String {
    auth.0.clone() // use username as "token"
}
