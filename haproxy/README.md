# HAProxy add-on

Notes for people who change this add-on: how it runs, what its scripts write and how to test it. To use HAProxy, install it from Andaru's web interface, under **System › Add-ons**.

The add-on runs the official `haproxy` image, HAProxy 3.2 (LTS), unmodified and pinned in [`manifest.json`](manifest.json). Starlark scripts, which Andaru runs, write its configuration and reload it. The background is in Andaru's [add-on scripts](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-30-addon-scripts-design.md), [rootless add-ons](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-30-rootless-addons-design.md) and [add-on settings and HAProxy](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-30-addon-settings-haproxy-design.md) designs.

## Runtime

- **Rootless:** HAProxy runs as the add-on's own user, with no capabilities. Andaru binds the add-on's ports, which the administrator adds and places, and HAProxy inherits them: a frontend's bind names a port, and the render script writes `bind fd@N` from the port's descriptors, or `quic+fd@N` for a UDP port, which serves HTTP/3 on an https frontend.
- **Process:** `haproxy -W -db` in master-worker mode, with its master CLI on `/run/andaru/sockets/master.sock`. The configuration and the files it reads are in `/run/andaru/settings`.
- **Settings changes reload HAProxy** (`settingsActivation: reload`): Andaru writes the new files, then the `reload` handler sends `reload` to the master CLI and expects `Success=1`. Open TCP connections finish on the old workers; open HTTP/3 connections are cut, since the new workers take over the shared UDP sockets, and clients reconnect. The master holds the inherited sockets, so it checks and loads the new configuration; when HAProxy refuses it, the old workers keep running and the reload fails. Andaru does not show HAProxy's reply.
- **Certificate renewals:** with the `certificate/renewed` grant, the event handler reloads HAProxy when a certificate its settings name is renewed, so new connections get it at once; open ones fare as on any other reload. A live `set ssl cert` swap needs the certificate's PEM, which a script never sees.
- **Health:** HAProxy answers on `127.0.0.1:8405`.
- **pfBlockerNG:** with `pfblockerngAccess`, Andaru mounts the folder of pfBlockerNG's SPOA socket at `/run/andaru/pfblockerng-spoa` and keeps the group that may connect for the container. HAProxy must not change its user or group, which would drop it.

## Scripts

- `scripts/haproxy.star`: `render`, `reload` and `on_event`.
- `scripts/conditions.star`: the condition catalog, `data/conditions.json`, checked against HAProxy's keyword dump, and the criterion of each rule condition.
- `scripts/values.star`: names, addresses, quoting and custom-text checks, spelled out, since Starlark has no regular expressions.
- `scripts/fields.star`: renders the manifest's condition properties from the catalog, for `check.sh`.

What the render script writes:

- no `nbthread` and no DH parameters; Mozilla's intermediate (TLS 1.2 and 1.3) or modern (TLS 1.3) profile, ECDHE only;
- network lists in files (`list-N.lst`), loaded with `-n` so HAProxy resolves no entry as a host name, each distinct list once;
- each TLS frontend's certificates as a crt-list (`crt-<frontend>.lst`), with each certificate's custom options on its line;
- servers given by host name resolved again while HAProxy runs (`resolvers default`, which HAProxy builds from `/etc/resolv.conf`), so a name that did not resolve at start comes back without a restart; TLS servers by host name get it as SNI, for health checks too (`check-sni`);
- for a frontend that asks pfBlockerNG: an SPOE filter (`pfblockerng.spoe`) that checks the client ahead of the frontend's rules, and the agent's backend, `_pfblockerng`, on the socket. With AppSec or CAPTCHA configured, the filter also passes the HTTP request and sends its body only up to 50 KiB. It serves pfBlockerNG's localized block and CAPTCHA pages and obeys Core's cookie and redirect instructions. HAProxy refuses a connection failure to Core only when the firewall's AppSec failure action is set to refuse requests;
- a shared frontend merged into its primary: its certificates join the primary's, and its rules follow the primary's;
- integer conditions with `-m int`, since an ACL keyword of the same name may parse its values otherwise;
- string values quoted, or refused when they cannot be, and names, addresses and numbers checked before they are written, so a value never becomes a flag or a second word;
- custom text as given. Section text may not start a line with a section keyword (taken from HAProxy 3.2's sources), an environment variable or a conditional block (`.if`), and single-line options may not hold a line break. A custom rule action gets the rule's conditions as its `if`.

Andaru validates the settings against the manifest before render runs: names, choices, ranges, required fields, keys and references. Render checks only what the manifest cannot express: HAProxy's own rules (which conditions a frontend type takes, the arguments a fetch needs), rules across fields (a shared frontend's primary, a default backend of the frontend's kind, HTTP health checks and cookies on HTTP backends), the ports and certificates Andaru passes, and anything that could break out of its place in the configuration. Its errors come back as findings at their settings paths, and block the apply.

## Conditions

`data/fetches.txt` and `data/acls.txt` are HAProxy's keyword dumps (`haproxy -dKsmp -q -c -f /dev/null` and `haproxy -dKacl -q -c -f /dev/null`) from the pinned image. `data/conditions.json` has an entry for each fetch the dump allows in a frontend's `tcp-request content` or `http-request` rules: 87 offered and 367 excluded. An offered entry has a title, a description, a category, the meaning of each argument and its default match method, and `tls` when it needs TLS terminated here (`terminated`) or passed through (`clienthello`). A deprecated fetch is offered with `deprecated` and its replacement. An excluded entry has its reason (`alias`, `internal`, `statistics`, `context`, `setup` or `type`) and a note. The script tests fail when the catalog misses a fetch of the dump or names one the dump no longer has.

## Tests

```sh
# The Andaru commit CI uses.
andaru=$(sed -n 's/.*andaru-addon-lint@\([0-9a-f]*\).*/\1/p' .github/workflows/lint.yml)
catalog=$(mktemp -d)
sh .github/collect-catalog.sh "$catalog"
go run "github.com/andaru-project/andaru/cmd/andaru-addon-lint@$andaru" test "$catalog" haproxy
bin=$(mktemp -d)
GOBIN="$bin" go install "github.com/andaru-project/andaru/cmd/andaru-addon-script@$andaru"
export ADDON_SCRIPT="$bin/andaru-addon-script"
sh haproxy/check.sh          # or: sh haproxy/check.sh update
```

- The `*_test.star` files check the rendered fixtures, `data/test-*.json`, against `data/test-*.golden`, hostile and invalid settings, the condition catalog and the handlers. A golden test that fails prints what render wrote, for a deliberate change.
- `check.sh` needs Podman, jq, OpenSSL and `unshare`, and runs the pinned image: it fails when HAProxy's keyword dumps changed, when the manifest's condition properties differ from what `scripts/fields.star` generates, or when HAProxy refuses what render writes for a fixture, with loopback listeners in place of the descriptors. `check.sh update` rewrites the dumps, the manifest's condition properties and their English in `i18n/en.json`.
