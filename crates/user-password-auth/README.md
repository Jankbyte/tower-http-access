# Username/password auth abstractions

Abstractions for implementing username/password authentication (like *basic*, *form-login*) in HTTP-based
applications, including HTTP Basic authentication and form login.

# Base abstractions

## Authentication provider

It's add [`UsernamePasswordAuthenticationProvider`] trait that should authenticate by [`Credentials`].
The default/demo implementation [`UserDetailAuthenticationProvider`] can be enabled by `user_details` feature.
User details and their services are available under `user_password_auth::user_detail`.

## Password

The `password` module is enabled by the `password` feature and provides [`AsyncPasswordHasher`]/[`AsyncPasswordVerifier`] - abstractions for hashing and
verifing passwords.

It has base implementation [`PlainHashPasswordManager`] for testing and concepts. For production usage recommend [`AsyncStringPasswordManager`] that wraps *[password-hash](https://docs.rs/password-hash/latest/password_hash/)* implementations (like *[argon2](https://docs.rs/argon2/latest/argon2/)*).

# Features

Available features:

| Name           | Description                                                            |
|----------------|------------------------------------------------------------------------|
| `user_details` | Enable [`UserDetail`] abstractions.                                    |
| `serde`        | Enable serialization for `UserDetail` (also enable this feature).      |
| `tracing`      | Enable [tracing](https://docs.rs/tracing/latest/tracing/) for logging. |
| `password`     | Enable [`AsyncPasswordHasher`] abstractions.                           |


[`UserDetail`]: crate::user_detail::UserDetail
[`Credentials`]: crate::Credentials
[`UserDetailAuthenticationProvider`]: crate::user_detail::UserDetailAuthenticationProvider
[`UsernamePasswordAuthenticationProvider`]: crate::UsernamePasswordAuthenticationProvider
[`AsyncPasswordHasher`]: crate::password::AsyncPasswordHasher
[`AsyncPasswordVerifier`]: crate::password::AsyncPasswordVerifier
[`AsyncStringPasswordManager`]: crate::password::AsyncStringPasswordManager
[`PlainHashPasswordManager`]: crate::password::PlainHashPasswordManager
