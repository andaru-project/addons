# 1.0.4

Tailscale 1.104.7 (`ghcr.io/tailscale/tailscale`, tag `v1.104.7`).

- A neutral icon of Andaru's own in place of Tailscale's mark.

# 1.0.3

Tailscale 1.104.7 (`ghcr.io/tailscale/tailscale`, tag `v1.104.7`).

- Every text the add-on shows is an i18n key, with its English in `i18n/en.json`, so it can be translated.

# 1.0.2

Tailscale 1.104.7 (`ghcr.io/tailscale/tailscale`, tag `v1.104.7`).

- Lists why it runs privileged, one reason per line, for Andaru's Privileged mode panel.

# 1.0.1

Tailscale 1.104.7 (`ghcr.io/tailscale/tailscale`, tag `v1.104.7`).

- Declares that it runs with system access, and why: it creates the `tailscale0` interface. Andaru marks it before install and shows the reason on its details page.

# 1.0.0

Tailscale 1.104.7 (`ghcr.io/tailscale/tailscale`, tag `v1.104.7`).

- First catalog release.
- Joins your tailnet through the `tailscale0` interface. Bind it to a firewall zone, and Andaru stays the only owner of the firewall.
- Supports an optional auth key for unattended enrollment, a custom tailnet hostname, advertised subnet routes, and four routing modes: standard node, accept peer routes, advertise exit node, or both.

See the [upstream release notes](https://tailscale.com/changelog) for Tailscale's own changes.
