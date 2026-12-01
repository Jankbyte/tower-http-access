# Tower HTTP Access Authorizers

Reusable authorization policies for `tower-http-access-core`.

# Features

Available features:

| Name              | Description                                                               |
|-------------------|---------------------------------------------------------------------------|
| `authorities`     | Enable [`authorities`] module that adds RBAC-model.                       |
| `request_matcher` | Enable [`request`] module that contains [`RequestAuthorizationProvider`]. |


[`authorities`]: crate::authorities
[`request`]: crate::request
[`RequestAuthorizationProvider`]: crate::request::RequestAuthorizationProvider
