# 0.1.4

HAProxy 3.2.28 (`docker.io/library/haproxy`, tag `3.2.28`).

- The settings pages' refusals are translatable: each is an i18n key with its English in `i18n/en.json`.

# 0.1.3

HAProxy 3.2.28 (`docker.io/library/haproxy`, tag `3.2.28`).

- Every text the add-on shows is an i18n key, with its English in `i18n/en.json`, so it can be translated.

# 0.1.2

HAProxy 3.2.28 (`docker.io/library/haproxy`, tag `3.2.28`).

- An icon for the add-on list.
- HAProxy 3.2.28 pinned again: Docker rebuilt the tag on a new base image.

# 0.1.1

HAProxy 3.2.28 (`docker.io/library/haproxy`, tag `3.2.28`).

- HAProxy 3.2.28, pinned by its exact release tag. Its new `h2_enabled` fetch, a process setting, is not offered as a condition: 87 are offered and 367 excluded.
- The settings pages refuse more mistakes as you type: a condition needs at least one value, a custom condition or rule needs its text, a redirect its location, and a health check path starts with `/` (an empty one checks `/`).
- The render script no longer repeats the checks the settings pages already make, so an error shows once, where you made it.

# 0.1.0

HAProxy 3.2.27 (`docker.io/library/haproxy`, tag `3.2`).

- First catalog release, before lab qualification.
- Frontends for HTTP, HTTPS, TCP and TCP with TLS terminated here, on ports you add; a UDP port on an HTTPS frontend serves HTTP/3. Shared frontends let several sites use one port.
- HTTP and TCP rules with conditions from HAProxy's own sample fetches, backends with health checks and stickiness, and custom configuration lines wherever HAProxy takes them.
- Settings changes and certificate renewals reload HAProxy: open TCP connections, HTTP/1 and HTTP/2 included, finish on the old workers, while open HTTP/3 connections are cut and clients reconnect.
