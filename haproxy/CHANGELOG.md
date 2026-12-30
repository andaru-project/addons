# 0.1.5

HAProxy 3.2.28.

- Frontends for HTTP, HTTPS and TCP, with TLS terminated on the firewall or passed through, on ports you add. A UDP port on an HTTPS frontend serves HTTP/3. Shared frontends let several sites use one port.
- HTTP and TCP rules that allow, deny or choose a backend. HTTP rules can also redirect and set headers. Conditions decide when a rule applies, such as the host, the path or the client's address.
- Backends with several servers, health checks and stickiness.
- Custom configuration lines where the settings are not enough.
- HAProxy reloads when its settings change and, if you allow it, when a certificate it uses is renewed. Open TCP connections, HTTP/1 and HTTP/2 included, finish as they are; open HTTP/3 connections are cut, and clients reconnect.
