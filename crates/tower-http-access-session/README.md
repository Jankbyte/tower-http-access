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

# Examples

Since looks complex, so it was moved into another crate-examples:

| Example              | Description                                               |
|----------------------|-----------------------------------------------------------|
| [axum-session-ssr]   | Demonstrate sessions and CSRF with server side rendering. |
| [session-react-axum] | Demonstrate sessions and CSRF with SPA (React).           |


[axum-session-ssr]: https://github.com/Jankbyte/tower-http-access/tree/test/examples/axum-session-ssr
[session-react-axum]: https://github.com/Jankbyte/tower-http-access/tree/test/examples/session-react-axum
