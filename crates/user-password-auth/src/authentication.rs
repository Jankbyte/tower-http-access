use crate::Credentials;
use futures_util::future::BoxFuture;
use std::{error::Error, future::Future, sync::Arc};

/// Authenticates decoded username/password credentials.
///
/// `Ok(Some(authentication))` means the credentials are valid, `Ok(None)` means they are invalid,
/// and `Err(error)` represents an internal backend failure.
pub trait UsernamePasswordAuthenticationProvider {
    /// Identity produced by successful authentication.
    type Authentication;
    /// Internal authentication backend error.
    type Error: Error;

    fn authenticate<'a>(
        &'a self,
        credentials: &'a Credentials,
    ) -> BoxFuture<'a, Result<Option<Self::Authentication>, Self::Error>>;
}

/// An authentication provider backed by a function or closure.
#[derive(Clone, Copy)]
pub struct FromFn<F>(F);

/// Creates an authentication provider from a function or async closure.
///
/// Credentials are cloned for each call so the future can own them.
/// Cloning the provider clones the supplied function or closure.
///
/// ```
/// use user_password_auth::{provider_from_fn, Credentials, UsernamePasswordAuthenticationProvider};
///
/// # async fn example() -> Result<(), std::convert::Infallible> {
/// let provider = provider_from_fn(async |credentials: Credentials| {
///     Ok::<_, std::convert::Infallible>(
///         (credentials.username == "admin" && credentials.password == "secret")
///             .then_some(credentials.username),
///     )
/// });
/// let identity = provider.authenticate(&Credentials::new("admin", "secret")).await?;
/// assert_eq!(identity.as_deref(), Some("admin"));
/// # Ok(())
/// # }
/// ```
pub fn provider_from_fn<F, Fut, A, E>(f: F) -> FromFn<F>
where
    F: Fn(Credentials) -> Fut + Sync,
    Fut: Future<Output = Result<Option<A>, E>> + Send,
    E: Error,
{
    FromFn(f)
}

impl<F, Fut, A, E> UsernamePasswordAuthenticationProvider for FromFn<F>
where
    F: Fn(Credentials) -> Fut + Sync,
    Fut: Future<Output = Result<Option<A>, E>> + Send,
    E: Error,
{
    type Authentication = A;
    type Error = E;

    fn authenticate<'a>(
        &'a self,
        credentials: &'a Credentials,
    ) -> BoxFuture<'a, Result<Option<A>, E>> {
        Box::pin(async move { (self.0)(credentials.clone()).await })
    }
}

/// Implementation for using with values that does not implement `Clone` or it's not cheap.
impl<T> UsernamePasswordAuthenticationProvider for Arc<T>
where
    T: UsernamePasswordAuthenticationProvider + ?Sized,
{
    /// Identity produced by successful authentication.
    type Authentication = T::Authentication;
    /// Internal authentication backend error.
    type Error = T::Error;

    fn authenticate<'a>(
        &'a self,
        credentials: &'a Credentials,
    ) -> BoxFuture<'a, Result<Option<Self::Authentication>, Self::Error>> {
        T::authenticate(self.as_ref(), credentials)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fmt, rc::Rc};

    #[tokio::test]
    async fn async_closure_preserves_authentication_outcomes() {
        let expected_password = String::from("secret");
        let provider = provider_from_fn(move |credentials: Credentials| {
            let expected_password = expected_password.clone();
            async move {
                tokio::task::yield_now().await;
                if credentials.username == "backend-error" {
                    return Err(std::io::Error::other("backend unavailable"));
                }
                Ok((credentials.password == expected_password).then_some(credentials.username))
            }
        });
        let cloned = provider.clone();
        assert_eq!(
            cloned
                .authenticate(&Credentials::new("user", "secret"))
                .await
                .unwrap(),
            Some(String::from("user")),
        );
        assert!(
            provider
                .authenticate(&Credentials::new("user", "wrong"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            provider
                .authenticate(&Credentials::new("backend-error", "secret"))
                .await
                .is_err()
        );

        let provider = provider_from_fn(async |credentials: Credentials| {
            tokio::task::yield_now().await;
            Ok::<_, std::convert::Infallible>(Some(credentials.username))
        });
        assert_eq!(
            provider
                .authenticate(&Credentials::new("async-user", "secret"))
                .await
                .unwrap(),
            Some(String::from("async-user")),
        );
    }

    struct LocalIdentity(Rc<()>);
    #[derive(Debug)]
    struct LocalError(Rc<()>);
    impl fmt::Display for LocalError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "local error ({})", Rc::strong_count(&self.0))
        }
    }
    impl Error for LocalError {}
    struct Provider(Rc<()>);
    impl UsernamePasswordAuthenticationProvider for Provider {
        type Authentication = LocalIdentity;
        type Error = LocalError;
        fn authenticate<'a>(
            &'a self,
            _: &'a Credentials,
        ) -> BoxFuture<'a, Result<Option<LocalIdentity>, LocalError>> {
            assert_eq!(Rc::strong_count(&self.0), 1);
            Box::pin(async { Ok(Some(LocalIdentity(Rc::new(())))) })
        }
    }
    #[tokio::test]
    async fn provider_accepts_non_clone_non_send_identity_and_local_error() {
        let identity = Provider(Rc::new(()))
            .authenticate(&Credentials::new("user", "password"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(Rc::strong_count(&identity.0), 1);
    }
}
