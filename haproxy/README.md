# HAProxy add-on

HAProxy 3.2 (LTS) as an Andaru add-on. This directory holds the add-on's image: the upstream `haproxy:3.2` image, pinned by digest, with `andaru-haproxy` as its main process. The catalog entry (`manifest.json`, i18n, icon) comes in a later change, once Andaru reads the settings features the manifest needs. Until then the catalog does not list the add-on.

The design is Andaru's [add-on settings and HAProxy spec](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-30-addon-settings-haproxy-design.md).

## andaru-haproxy

- `andaru-haproxy check` reads the settings, writes `/tmp/haproxy.cfg` with its list and crt-list files, and checks them with `haproxy -c`. It exits non-zero with HAProxy's message when HAProxy refuses them.
- `andaru-haproxy run` does the same, then runs `haproxy -W -db` with its runtime API on `/tmp/haproxy.sock`, inside the container only. It forwards `SIGTERM`, `SIGINT` and `SIGUSR1` (the image's stop signal, a graceful stop) to HAProxy, and serves the health check on `127.0.0.1:8405` (`-health`): 200 while the runtime API answers.

With `ANDARU_BUS_SOCKET` and `ANDARU_BUS_TOKEN_FILE` set (the `certificate/renewed` grant), `run` subscribes to `certificate/renewed` as `addon.haproxy`. When a certificate its settings name is renewed, it hands the new file to HAProxy over the runtime API: `set ssl cert`, then `commit ssl cert`, or `abort ssl cert` when HAProxy refuses it, which keeps the old certificate. Each time it subscribes, it does so for every certificate, so a renewal missed while the bus was away still takes effect.

The settings are JSON files in `/run/andaru/settings` (`-settings`), one per top-level property: `frontends.json`, `httpRules.json`, `tcpRules.json` and `backends.json` (lists) and `general.json` (an object). `generator/testdata` has an example of each. An enum setting is an array of its options, as Andaru stores it. Unknown fields are refused.

What the generator writes:

- no `nbthread` and no DH parameters; Mozilla's intermediate (TLS 1.2 and 1.3) or modern (TLS 1.3) profile, ECDHE only;
- network lists in files under `/tmp/lists`, loaded with `-n` so HAProxy resolves no entry as a host name, each distinct list once;
- each frontend's certificates as a crt-list, with each certificate's custom options on its line;
- servers given by host name resolved again while HAProxy runs (`resolvers default`, which HAProxy builds from `/etc/resolv.conf`), so a name that did not resolve at start comes back without a restart; TLS servers by host name get it as SNI, for health checks too;
- a shared frontend merged into its primary: its certificates join the primary's, and its rules follow the primary's;
- every value quoted, or refused when it cannot be: names, addresses, header names and argument values are checked, and a value never becomes a flag or a second word;
- custom text as given. Section text may not start a line with a section keyword (taken from HAProxy 3.2's sources), an environment variable or a conditional block (`.if`), and single-line options may not hold a line break. A custom rule action gets the rule's conditions as its `if`.

## Conditions

`acl/fetches.txt` and `acl/acls.txt` are HAProxy's keyword dumps (`haproxy -dKsmp -q -c -f /dev/null` and `haproxy -dKacl -q -c -f /dev/null`). The image build fails when the image's HAProxy prints anything else, so a new HAProxy needs new dumps:

```sh
podman run --rm docker.io/library/haproxy:3.2@sha256:… haproxy -dKsmp -q -c -f /dev/null > acl/fetches.txt
podman run --rm docker.io/library/haproxy:3.2@sha256:… haproxy -dKacl -q -c -f /dev/null > acl/acls.txt
```

`acl/catalog.json` has an entry for each fetch the dump allows in a frontend's `tcp-request content` or `http-request` rules. An offered entry has a title, a description, a category, the meaning of each argument and its default match method, and `tls` when it needs TLS terminated here (`terminated`) or passed through (`clienthello`). A deprecated fetch is offered with `deprecated` and its replacement. An excluded entry has its reason (`alias`, `internal`, `statistics`, `context`, `setup` or `type`) and a note. `go test ./acl` fails when the catalog misses a fetch of the dump or names one the dump no longer has.

`go run ./cmd/condition-fields` prints the manifest's condition properties for HTTP and TCP rules, generated from the catalog.

## Tests

```sh
go vet ./... && go test ./...
go test ./generator -run Golden -update   # rewrite the golden configurations after a deliberate change
podman build -f Containerfile .           # also checks the dumps and runs haproxy -c on the fixtures
```
