<div align="center">
  <h3>🦀 Tower HTTP Access</h3>
</div>

Composable HTTP authentication and authorization middleware for Tower + Hyper, with optional Axum integration.

**Early-stage and experimental. Expect breaking changes.**

```rust
use axum::{Router, http::Method, routing::method_routing::get, serve};
use std::{convert::Infallible, sync::Arc};
use tokio::net::TcpListener;
use tower_http_access_authorizers::request::RequestAuthorizationProvider;
use tower_http_access_basic::BasicRequestAuthenticator;
use tower_http_access_core::{authentication::Authenticated, security_layer::SecurityLayer};
use user_password_auth::provider_from_fn;

#[derive(Clone)]
struct Principal(Arc<String>);

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let provider = provider_from_fn(async |credentials| {
        if credentials.username == "alex" && credentials.password == "alex123" {
            Ok::<_, Infallible>(Some(Principal(Arc::new(credentials.username))))
        } else {
            Ok::<_, Infallible>(None)
        }
    });

    let authenticator = BasicRequestAuthenticator::new(provider);

    let authorizer = Arc::new(
        RequestAuthorizationProvider::<Principal>::builder()
            .method_matchers(Method::GET, "/me")
            .authenticated()
            .method_matchers(Method::GET, "/protected")
            .authenticated()
            .any_request()
            .permit_all()
            .build()?,
    );

    let security = SecurityLayer::new_with_entry_point(authenticator, authorizer);

    let app_router = Router::new()
        .route(
            "/me",
            get(async |Authenticated(principal): Authenticated<Principal>| {
                format!("Authenticated as {}", principal.0)
            }),
        )
        .route("/public", get(async || "Public endpoint".to_owned()))
        .route("/protected", get(async || "Protected endpoint".to_owned()))
        .layer(security);
    let listener = TcpListener::bind("127.0.0.1:3000").await?;
    serve(listener, app_router).await?;

    Ok(())
}
```

The full example available [here](examples/hello-world).
