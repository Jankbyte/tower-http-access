# Tower Request Chain

Select one complete Tower HTTP middleware stack using ordered request matchers.
The first matching chain is final, including errors and rejection responses.
This crate is independent of authentication and authorization.

Each stack wraps a clone of the same application service. All stacks must use
compatible request, response, and error types. Matchers inspect request parts
before selected middleware runs; bodies are not inspected. Place the layer
outside nested routers when matching full application paths.

A fallback is required: configure a stack, explicit pass-through, or an empty
HTTP 403 response with `fallback_deny()`.

## Readiness and performance

Selection scans matchers in declaration order. Only the selected service is
polled for readiness; an unavailable unrelated stack does not block dispatch.
`poll_ready` accepts requests immediately, and the returned future waits for the
selected stack. Use an outer concurrency limit when admission control is needed.
Service clones must preserve shared queues and concurrency limits.

Unlike Tower's *[Steer](https://docs.rs/tower/latest/tower/steer/index.html)*, this does not wait for every branch to become ready.
It is HTTP-specific, requires cloneable services, and uses boxed services/futures.

# Examples

Simple example, based on [axum](https://docs.rs/axum/latest/axum/):

```rust,no_run
use axum::{
    Extension, Router,
    body::Body,
    extract::Request,
    middleware::{Next, from_fn},
    routing::{Route, method_routing::get},
    serve,
};
use http_request_matcher::MediaTypeRequestMatcher;
use std::convert::Infallible;
use tokio::net::TcpListener;
use tower_request_chain::RequestChainLayer;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let inserter = |content: TriggeredChain| {
        from_fn(move |mut request: Request, next: Next| {
            let content = content.clone();

            async move {
                request.extensions_mut().insert(content);
                next.run(request).await
            }
        })
    };
    let chain = RequestChainLayer::<Route, Body, Body, Infallible>::builder()
        .chain(
            MediaTypeRequestMatcher::new(["text/html"])?.with_ignored_media_types(["*/*"])?,
            inserter(TriggeredChain::Html),
        )
        .chain(
            MediaTypeRequestMatcher::new(["application/json"])?
                .with_ignored_media_types(["*/*"])?,
            inserter(TriggeredChain::Json),
        )
        .fallback(inserter(TriggeredChain::Other))
        .build()?;

    let app = Router::new().route("/", get(endpoint)).layer(chain);
    let listener = TcpListener::bind("127.0.0.1:3000").await?;
    serve(listener, app).await?;
    Ok(())
}

#[derive(Clone, Debug)]
enum TriggeredChain {
    Html,
    Json,
    Other,
}

async fn endpoint(Extension(trigger): Extension<TriggeredChain>) -> String {
    format!("Triggered chain: {:?}", trigger)
}
```
