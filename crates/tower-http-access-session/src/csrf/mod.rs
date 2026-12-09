//! The components for configurting layer for prevent [CSRF-attacks](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/CSRF).
//! This layer maybe useful for cookie-based applications (SPA/SSR).

mod core;
pub use core::{CsrfToken, CsrfTokenRepository};

mod layer;
pub use layer::{
    CsrfBody, CsrfBodyError, CsrfFailure, CsrfFailureHandler, CsrfLayer, CsrfService,
    DefaultCsrfFailureHandler, UnsafeCsrfMethods,
};

mod repositories;
pub use repositories::{
    CookieCsrfTokenRepository, CsrfRepositoryError, HttpSessionCsrfTokenRepository,
};
