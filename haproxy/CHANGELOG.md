# 0.1.0

HAProxy 3.2.27 (`docker.io/library/haproxy`, tag `3.2`).

- First catalog release, before lab qualification.
- Frontends for HTTP, HTTPS, TCP and TCP with TLS terminated here, on ports you add; a UDP port on an HTTPS frontend serves HTTP/3. Shared frontends let several sites use one port.
- HTTP and TCP rules with conditions from HAProxy's own sample fetches, backends with health checks and stickiness, and custom configuration lines wherever HAProxy takes them.
- Settings changes and certificate renewals reload HAProxy: open TCP connections, HTTP/1 and HTTP/2 included, finish on the old workers, while open HTTP/3 connections are cut and clients reconnect.
