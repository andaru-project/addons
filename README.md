# Andaru add-on catalog

This repository is the catalog of add-ons that [Andaru](https://github.com/andaru-project/andaru) appliances can install. Each add-on is a digest-pinned container image plus a manifest that describes its settings, interfaces, storage and logs.

Appliances download the catalog from <https://addons.andaru.io/>. They accept it only when `catalog.json` carries a valid Ed25519 signature from the key whose public half ships in the Andaru image. That public key is also in [`catalog.pub`](catalog.pub).

## Layout

Each add-on is one directory named after its slug:

```text
<slug>/
  manifest.json     required: the add-on manifest (v1)
  icon.svg          optional: static SVG, at most 64 KiB
  CHANGELOG.md      optional: release notes in Markdown, at most 1 MiB
  i18n/<locale>.json  texts for {"i18n": "key"} references: every text the manifest shows is one, with en.json
  scripts/<name>.star optional: Starlark scripts Andaru runs, such as render and reload handlers, and their tests
  data/<name>       optional: files the scripts read
```

Scripts are reviewed with the manifest, in the same pull request; their contract is in Andaru's [add-on scripts design](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-30-addon-scripts-design.md). An add-on directory may also hold files that are not part of the catalog, such as `haproxy/`'s README and `check.sh`. CI lints and publishes only the files above, and a directory without `manifest.json` is not in the catalog yet. Top-level files such as this README and directories starting with `.` are ignored. The manifest contract is in Andaru's [add-ons design](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-27-addons-design.md).

## Adding or updating an add-on

1. Pin `runtime.image` to the multi-arch index digest (`<registry>/<repo>@sha256:…`). It must cover `linux/amd64` and `linux/arm64`.
2. Set `runtime.imageTag` to the upstream tag that resolves to that digest today: an exact release tag (`3.2.28`), not a floating one (`3.2`) that moves with every upstream patch. If the image has no release tag, repeat the digest. Docker's official images still rebuild an exact tag in place when its base image changes. The registry check then fails for an add-on a pull request changes: pin the digest the tag names now, and rerun the add-on's checks (`haproxy/check.sh` for HAProxy).
3. Bump `version`, update `application.version` and add a `CHANGELOG.md` entry.
   Write every text the add-on shows (titles, descriptions, options, reasons) as an `{"i18n": "key"}` reference, with its
   English in `i18n/en.json`: the lint refuses English in the manifest, so everything can be translated. Only `name` and
   `application.name`, product names, stay plain.
   An add-on runs rootless, with no capabilities or devices, unless it declares `systemAccess` with the reasons it
   needs more: `reasons`, one short action per thing it does with that access ("Create the tailscale0 network
   interface"). Andaru marks such an add-on Privileged and lists the reasons on its details page.
4. Check it locally, on the catalog files only, as CI does:

   ```sh
   andaru=$(sed -n 's/.*andaru-addon-lint@\([0-9a-f]*\).*/\1/p' .github/workflows/lint.yml)
   catalog=$(mktemp -d)
   sh .github/collect-catalog.sh "$catalog"
   go run "github.com/andaru-project/andaru/cmd/andaru-addon-lint@$andaru" -registry "$catalog" <slug>
   go run "github.com/andaru-project/andaru/cmd/andaru-addon-lint@$andaru" test "$catalog" <slug>
   ```

5. Open a pull request. CI runs the same lint and script tests on the whole catalog, and the registry check on the add-ons you changed.

## Publishing

Every push to `main` publishes the catalog in three jobs:

1. **Build:** validates the catalog with `andaru-addon-lint` and writes `catalog.json`, which lists each file's path, size and SHA-256. Its serial is the commit time, and the job refuses a serial that is not above the one already published, so re-running an older run cannot roll appliances back. This job has no access to the signing key.
2. **Sign:** runs in the `catalog-signing` environment, which only `main` can use. It checks every file against `catalog.json` with `sha256sum` and `jq` alone, then signs the index into `catalog.json.sig` with `openssl`.
3. **Deploy:** publishes the signed site to GitHub Pages at <https://addons.andaru.io/>.

Appliances refuse an index whose signature does not verify, whose serial is lower than the one they already hold, or that lists a file whose hash does not match.

## License

[AGPL-3.0-or-later](LICENSE), the same as Andaru, except for `vector/icon.svg`, Vector's mark, which is under MPL-2.0; the file names its source.

The software that an add-on installs has its own license. Product names and marks belong to their owners and only identify that software.
