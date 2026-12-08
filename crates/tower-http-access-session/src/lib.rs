#![doc = include_str!("../README.md")]

mod authenticator;
pub use authenticator::{SessionIdentityProvider, SessionRequestAuthenticator};

mod stored_identity;
pub use stored_identity::SessionStoredIdentity;

#[cfg(feature = "form_login")]
mod session_set_success_handler;
#[cfg(feature = "form_login")]
pub use session_set_success_handler::SessionSetSuccessHandler;

#[cfg(feature = "browser_matcher")]
mod browser_matcher;
#[cfg(feature = "browser_matcher")]
pub use browser_matcher::BrowserRequestMatcher;

#[cfg(feature = "session_matcher")]
mod session_matcher;
#[cfg(feature = "session_matcher")]
pub use session_matcher::SessionCookieRequestMatcher;

pub mod entry_point;

#[cfg(feature = "csrf")]
pub mod csrf;
