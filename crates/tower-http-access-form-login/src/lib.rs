#![doc = include_str!("../README.md")]

mod remember_me;
pub use remember_me::{NullRememberMeService, RememberMeService};

mod error;
pub use error::{FormLoginError, InvalidRedirectPath};

mod handlers;
pub use handlers::{
    DefaultFailureHandler, DefaultSuccessHandler, FailureHandler, RedirectFormLoginHandler,
    SuccessHandler,
};

mod tower_layer;
pub use tower_layer::{FormLoginLayer, FormLoginService};
