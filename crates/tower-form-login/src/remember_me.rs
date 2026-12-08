use futures_util::future::BoxFuture;
use http::request::Parts;
use std::{convert::Infallible, marker::PhantomData};

pub trait RememberMeService: Send + Sync {
    type Authentication;
    type Error: std::error::Error;

    fn save<'a>(
        &'a self,
        request: &'a Parts,
        authentication: &'a Self::Authentication,
    ) -> BoxFuture<'a, Result<(), Self::Error>>;

    /// Load authentication.
    ///
    /// The implementation should use contact:
    ///
    /// * `Ok(Some(auth))` - valid authentication.
    /// * `Ok(None)` - authentication not found or expired.
    /// * `Err(err)` - operational failure, such as unavailable user storage.
    ///
    fn load<'a>(
        &'a self,
        request: &'a Parts,
    ) -> BoxFuture<'a, Result<Option<Self::Authentication>, Self::Error>>;
}

/// Implementation of [`RememberMeService`] that do nothing: `save` just return `Ok(())` and `load` return `Ok(None)`.
pub struct NullRememberMeService<A>(PhantomData<fn() -> A>);

impl<A> Clone for NullRememberMeService<A> {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl<A> std::default::Default for NullRememberMeService<A> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<A> RememberMeService for NullRememberMeService<A> {
    type Authentication = A;
    type Error = Infallible;

    fn save<'a>(
        &'a self,
        _: &'a Parts,
        _: &'a Self::Authentication,
    ) -> BoxFuture<'a, Result<(), Self::Error>> {
        Box::pin(async { Ok(()) })
    }

    fn load<'a>(
        &'a self,
        _: &'a Parts,
    ) -> BoxFuture<'a, Result<Option<Self::Authentication>, Self::Error>> {
        Box::pin(async { Ok(None) })
    }
}
