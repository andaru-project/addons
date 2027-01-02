# 0.1.9

HAProxy 3.2.31.

# 0.1.8

- The HAProxy add-on also loads with Andaru extension API 1.0.0. On a development firewall, first install an Andaru build containing [andaru#1180](https://github.com/andaru-project/andaru/pull/1180) that still advertises API 1.1.0. Then update HAProxy to 0.1.8, apply and confirm the change, and install the Andaru build that advertises API 1.0.0.

# 0.1.7

- Frontends that ask pfBlockerNG can use CrowdSec AppSec and CAPTCHA when set up on the firewall. The block and CAPTCHA pages use a browser language pfBlockerNG supports. If pfBlockerNG does not answer, HAProxy lets requests pass unless AppSec is set to refuse them.

# 0.1.6

HAProxy 3.2.28.

- An HTTP or HTTPS frontend can ask pfBlockerNG about each client and refuse one that pfBlockerNG blocks: a client in a Deny group, or one that CrowdSec bans. Turn it on for a frontend with "Ask pfBlockerNG about each client". While pfBlockerNG does not answer, requests pass.
- This version needs Andaru 0.6.0 or newer. An older Andaru does not offer it.

# 0.1.5

HAProxy 3.2.28.

- Frontends for HTTP, HTTPS and TCP, with TLS terminated on the firewall or passed through, on ports you add. A UDP port on an HTTPS frontend serves HTTP/3. Shared frontends let several sites use one port.
- HTTP and TCP rules that allow, deny or choose a backend. HTTP rules can also redirect and set headers. Conditions decide when a rule applies, such as the host, the path or the client's address.
- Backends with several servers, health checks and stickiness.
- Custom configuration lines where the settings are not enough.
- HAProxy reloads when its settings change and, if you allow it, when a certificate it uses is renewed. Open TCP connections, HTTP/1 and HTTP/2 included, finish as they are; open HTTP/3 connections are cut, and clients reconnect.
