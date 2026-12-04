# Hello world

The hello world example for demonstrating `tower-http-access` ables.

Testing:
```bash
cargo run --bin hello-world
# 401
curl -v http://localhost:3000/me
# 200
curl -u "alex:alex123" -v http://localhost:3000/me
# 200
curl -v http://localhost:3000/public
# 401
curl -v http://localhost:3000/protected
# 200
curl -u "alex:alex123" -v http://localhost:3000/protected
```
