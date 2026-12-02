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

```rust
use bytes::Bytes;
use http::{Request, Response};
use http_request_matcher::PathPatternRequestMatcher;
use std::{convert::Infallible, time::Duration};
use tower::{ServiceExt, timeout::TimeoutLayer};
use tower_layer::Layer;
use tower_request_chain::RequestChainLayer;

# #[tokio::main(flavor = "current_thread")]
# async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
let app = tower::service_fn(|request: Request<Bytes>| async move {
    Ok::<_, Infallible>(Response::new(request.into_body()))
});
let layer = RequestChainLayer::builder()
    .chain(PathPatternRequestMatcher::new("/fast/{*path}")?,
        TimeoutLayer::new(Duration::from_secs(1)))
    .fallback(TimeoutLayer::new(Duration::from_secs(30)))
    .build()?;
let response = layer.layer(app).oneshot(
    Request::builder().uri("/fast/example").body(Bytes::new())?
).await?;
assert_eq!(response.status(), 200);
# Ok(())
# }
```

## Readiness and performance

Selection scans matchers in declaration order. Only the selected service is
polled for readiness; an unavailable unrelated stack does not block dispatch.
`poll_ready` accepts requests immediately, and the returned future waits for the
selected stack. Use an outer concurrency limit when admission control is needed.
Service clones must preserve shared queues and concurrency limits.

Unlike Tower's *[Steer](https://docs.rs/tower/latest/tower/steer/index.html)*, this does not wait for every branch to become ready.
It is HTTP-specific, requires cloneable services, and uses boxed services/futures.
