# Andaru add-ons

Add-ons are extra software that an [Andaru](https://andaru.io/) firewall can run. Each one runs in its own container, and you install and set it up in Andaru's web interface.

| Add-on | What it does |
| --- | --- |
| [HAProxy](haproxy/) | Load balancer and reverse proxy for HTTP, HTTPS, HTTP/3 and TCP. |
| [Tailscale](tailscale/) | Mesh VPN: connects the firewall to your tailnet. |
| [Vector](vector/) | Sends the firewall's logs to Loki, Elasticsearch, OpenSearch and others. |

<https://addons.andaru.io/> shows the same add-ons with their versions and the access each one needs.

## Install an add-on

1. In Andaru, open **System › Add-ons**.
2. Choose **Install** on the add-on. Andaru downloads it, checks it and installs it turned off.
3. Set it up. Once the download has finished, turn on **Enable add-on** and choose **Save settings**.
4. Open **Review and apply** and apply the change. When the add-on has started, choose **Confirm**: without it, Andaru undoes the change after a short time.

## Propose an add-on

[Open an issue](https://github.com/andaru-project/addons/issues/new) that says what the software would do on a firewall, and names its container image. An add-on gets into the catalog through a reviewed pull request.

## Add or update an add-on

Each add-on is one directory named after its slug:

```text
<slug>/
  manifest.json          required: settings, interfaces, storage, access and logs
  i18n/<locale>.json     the texts the manifest and the scripts refer to; en.json is required for them
  icon.svg               optional: static SVG, at most 64 KiB
  CHANGELOG.md           optional: release notes in Markdown, at most 1 MiB
  scripts/<name>.star    optional: Starlark scripts Andaru runs, such as render and reload handlers, and their tests
  data/<name>            optional: files the scripts read
```

Only these files go into the catalog. A directory may hold others, such as `haproxy/README.md` and `haproxy/check.sh`, and one without `manifest.json` is not in the catalog. The easiest start is a copy of an existing add-on. Andaru's [add-ons design](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-27-addons-design.md) and [add-on scripts design](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-30-addon-scripts-design.md) give the background; `andaru-addon-lint` decides what is valid.

1. **Pin the image.** `runtime.image` is the digest of the multi-architecture index (`<registry>/<repo>@sha256:…`), which must cover `linux/amd64` and `linux/arm64`. `runtime.imageTag` is the exact release tag that names that digest today (`3.2.28`), not a floating one (`3.2`). If the image has no release tag, repeat the digest.
2. **Set the versions.** Raise `version` with every change to the add-on, and `application.version` when the software itself changes. Describe what changes for users in `CHANGELOG.md`.
3. **Write texts as keys.** Every text the add-on shows is an `{"i18n": "key"}` reference with its English in `i18n/en.json`, so it can be translated. Only `name` and `application.name`, which are product names, stay plain. [AGENTS.md](AGENTS.md) has the details.
4. **Declare access.** An add-on runs rootless, with no capabilities or devices. One that needs more declares `systemAccess`, one that reads the firewall's logs declares `journalAccess`, and one that asks pfBlockerNG about clients declares `pfblockerngAccess`, which needs `andaru.extension-api` `>=1.0.0`. Each takes `reasons`, one short action each ("Create the tailscale0 network interface"), which Andaru shows before the add-on is installed.
5. **Check it**, as the next section says, and open a pull request.

### Upstream update proposals

The **Check upstream add-on versions** workflow runs daily at 06:23 UTC. It tracks patches on HAProxy's current maintenance branch, Tailscale's stable container releases, and Vector's released Debian images. Each add-on has one bot-managed PR branch (`bot/upstream-<slug>`). Closing a proposal without merging skips that version and digest on later runs. If a proposal needs additional changes, close it and start a maintainer PR from its commit on a new branch. The bot refreshes its own branches from `main`. The workflow validates the exact tag and its multi-architecture digest before opening or updating a proposal.

Run the workflow manually from `main` to verify upstream availability. **Dry run** is on by default for manual runs. To let the workflow open a PR, turn it off. A maintainer with write access selects **Approve workflows to run** on GitHub Actions bot PRs to start the catalog checks. The repo must allow GitHub Actions to create pull requests.

### Run the checks

The first command checks the whole catalog, and that the image's tag names the pinned digest. The second runs the add-on's script tests.

```sh
slug=haproxy   # your add-on's directory
andaru=$(sed -n 's/.*andaru-addon-lint@\([0-9a-f]*\).*/\1/p' .github/workflows/lint.yml)
catalog=$(mktemp -d)
sh .github/collect-catalog.sh "$catalog"
go run "github.com/andaru-project/andaru/cmd/andaru-addon-lint@$andaru" -registry "$catalog" "$slug"
go run "github.com/andaru-project/andaru/cmd/andaru-addon-lint@$andaru" test "$catalog" "$slug"
```

HAProxy and Vector also have a `check.sh`, which runs their pinned images. The top of each file lists the programs it needs.

```sh
bin=$(mktemp -d)
GOBIN="$bin" go install "github.com/andaru-project/andaru/cmd/andaru-addon-script@$andaru"
ADDON_SCRIPT="$bin/andaru-addon-script" sh "$slug/check.sh"
```

CI runs all of this on every pull request, with the image tag check for the add-ons whose manifest changed. That check can fail although you changed nothing about the image: some registries, Docker's official images among them, rebuild a release tag when its base image changes. Pin the digest the tag names now, and run `check.sh` again.

## How Andaru trusts the catalog

Andaru downloads the catalog from <https://addons.andaru.io/>. It accepts [`catalog.json`](https://addons.andaru.io/catalog.json), the list of every file with its size and SHA-256, only with a valid signature, [`catalog.json.sig`](https://addons.andaru.io/catalog.json.sig). The public key ships in the Andaru image, and is also here as [`catalog.pub`](catalog.pub). Andaru refuses a file that does not match the list, and a catalog older than the one it has. The container images are not on this site: Andaru downloads each from its registry, by the digest in the add-on's manifest.

A push to `main` publishes the catalog in three jobs:

1. **Build:** validates the catalog, runs the script tests, and writes `catalog.json` and the web page. The catalog's serial number is the commit's time and must be above the published one, so an older run cannot publish again. This job has no access to the signing key.
2. **Sign:** checks every file against `catalog.json` with standard tools and signs it. It runs no code from this repository. The web page, its license and the public key are added after that: they are not part of the signed catalog, and Andaru never reads them.
3. **Deploy:** publishes the result to GitHub Pages.

## License

[AGPL-3.0-or-later](LICENSE), the same as Andaru, except for `vector/icon.svg`, Vector's mark, which is under MPL-2.0; the file names its source.

The software that an add-on installs has its own license. Product names and marks belong to their owners and only identify that software.
