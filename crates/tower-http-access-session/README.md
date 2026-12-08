# Tower HTTP Access Session

The extension for integrate [`tower-sessions`](https://docs.rs/tower-sessions/latest/tower_sessions/) with [`tower-http-access`](https://docs.rs/tower-http-access-core/latest/tower_http_access_core/).

# Features

Available features:

| Name              | Description                                                    |
|-------------------|----------------------------------------------------------------|
| `tracing`         | Enable tracing.                                                |
| `form_login`      | Add implementations for integrating with [`FormLoginService`]. |
| `browser_matcher` | Enable [`BrowserRequestMatcher`].                              |
| `session_matcher` | Enable [`SessionCookieRequestMatcher`].                        |
| `csrf`            | Enable [`csrf`] module for implementing CSRF-protection.       |


[`FormLoginService`]: https://docs.rs/tower-form-login/0.0.1/tower_form_login/struct.FormLoginService.html
[`BrowserRequestMatcher`]: crate::BrowserRequestMatcher
[`SessionCookieRequestMatcher`]: crate::SessionCookieRequestMatcher
[`csrf`]: crate::csrf
