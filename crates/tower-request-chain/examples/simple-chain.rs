//! Usage:
//!
//! ```bash
//! cargo run -p tower-request-chain --example simple-chain
//! # Html
//! curl -H "Accept: text/html" -v http://localhost:3000/
//! # Json
//! curl -H "Accept: application/json" -v http://localhost:3000/
//! # Other
//! curl -H "Accept: text/html1" -v http://localhost:3000/
//! ```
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
