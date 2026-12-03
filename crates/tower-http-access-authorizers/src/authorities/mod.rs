//! Reusable authority checks and optional request-builder extensions.
//!
//! With `req-auth-provider`, import `AuthorityRuleExt` to add authority policies
//! to a selected request rule.

mod providers;
pub use providers::{
    AllAuthoritiesAuthorizationProvider, AnyAuthorityAuthorizationProvider,
    AuthorityAuthorizationProvider, HasAuthorities,
};

#[cfg(feature = "req-auth-provider")]
mod request;
#[cfg(feature = "req-auth-provider")]
pub use request::AuthorityRuleExt;
