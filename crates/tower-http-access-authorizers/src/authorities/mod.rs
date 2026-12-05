//! Reusable authority checks and optional request-builder extensions.
//!
//! With `req-auth-provider`, import `AuthorityRuleExt` to add authority policies
//! to a selected request rule.
//!
//! # Examples
//!
//! ```rust
//! use tower_http_access_authorizers::{
//!    request::RequestAuthorizationProvider,
//!    authorities::{AuthorityRuleExt, HasAuthorities},
//! };
//! use http::Method;
//!
//! struct User {
//!    authorities: Vec<String>
//! }
//!
//! impl HasAuthorities for User {
//!     fn has_authority(&self, authority: &str) -> bool {
//!         self.authorities.iter()
//!             .any(|user_authority| user_authority == authority)
//!     }
//! }
//!
//! let authorizer = RequestAuthorizationProvider::<User>::builder()
//!     .method_matchers(Method::POST, "/api/v1/notes")
//!     .has_authority("Create")
//!     .method_matchers(Method::PUT, "/api/v1/notes/{id}")
//!     .has_all_authorities(["Create", "Replace"])
//!     .method_matchers(Method::GET, "/api/v1/notes/{id}")
//!     .has_authority("Read")
//!     .method_matchers(Method::DELETE, "/api/v1/notes/{id}")
//!     .has_authority("Delete")
//!     .request_matchers("/api/v1/users/{*rest}")
//!     .has_any_authority(["Admin", "UserManager"])
//!     .build()
//!     .unwrap();
//! ```

mod providers;
pub use providers::{
    AllAuthoritiesAuthorizationProvider, AnyAuthorityAuthorizationProvider,
    AuthorityAuthorizationProvider, HasAuthorities,
};

#[cfg(feature = "req-auth-provider")]
mod request;
#[cfg(feature = "req-auth-provider")]
pub use request::AuthorityRuleExt;
