# 0.1.5

HAProxy 3.2.28.

- Frontends for HTTP, HTTPS and TCP, with TLS terminated on the firewall or passed through, on ports you add. A UDP port on an HTTPS frontend serves HTTP/3. Shared frontends let several sites use one port.
- HTTP and TCP rules that choose a backend, deny, allow, redirect or set a header, on conditions such as the host, the path or the client's address.
- Backends with several servers, health checks and stickiness.
- Custom configuration lines where the settings are not enough.
- Settings changes and certificate renewals reload HAProxy. Open TCP connections, HTTP/1 and HTTP/2 included, finish as they are; open HTTP/3 connections are cut, and clients reconnect.
