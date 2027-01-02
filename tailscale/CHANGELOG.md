# 1.0.6

Tailscale 1.106.6.

# 1.0.5

Tailscale 1.104.7.

- Connects this firewall to your tailnet through the `tailscale0` interface. You place it in a firewall zone, and Andaru's rules decide what passes.
- Signs in with an auth key, or with the login URL in Tailscale's log.
- Shares networks with your tailnet, uses the networks other devices share, and can offer this firewall as an exit node.

See the [upstream release notes](https://tailscale.com/changelog) for Tailscale's own changes.
