#![doc = include_str!("../README.md")]

mod authentication;
mod credentials;
#[cfg(feature = "password")]
pub mod password;
#[cfg(feature = "user_details")]
pub mod user_detail;

pub use authentication::{FromFn, UsernamePasswordAuthenticationProvider, provider_from_fn};
pub use credentials::Credentials;
