# Tower HTTP Access - Authorizers

Collection of common authorizers (implementations of [AuthorizationProvider](https://docs.rs/tower-http-access-core/0.0.1/tower_http_access_core/authorization/trait.AuthorizationProvider.html)) for *[tower-http-access-core](https://crates.io/crates/tower-http-access-core)*, that can be useful for some cases.

# Features

Available features:

| Name                | Description                                                               |
|---------------------|---------------------------------------------------------------------------|
| `authorities`       | Enable [`authorities`] module that adds RBAC-model.                       |
| `req-auth-provider` | Enable [`request`] module that contains [`RequestAuthorizationProvider`]. |


[`authorities`]: crate::authorities
[`request`]: crate::request
[`RequestAuthorizationProvider`]: crate::request::RequestAuthorizationProvider
