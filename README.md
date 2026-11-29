# Andaru add-on catalog

This repository is the catalog of add-ons that [Andaru](https://github.com/andaru-project/andaru) appliances can install. Each add-on is a digest-pinned container image plus a manifest that describes its settings, interfaces, storage and logs.

Appliances download the catalog from <https://andaru-project.github.io/addons/>. They accept it only when `catalog.json` carries a valid Ed25519 signature from the key whose public half ships in the Andaru image. That public key is also in [`catalog.pub`](catalog.pub).

## Layout

Each add-on is one directory named after its slug:

```text
<slug>/
  manifest.json     required: the add-on manifest (v1)
  icon.svg          optional: static SVG, at most 64 KiB
  CHANGELOG.md      optional: release notes in Markdown, at most 1 MiB
  i18n/<locale>.json  optional: texts for {"i18n": "key"} references; en.json is required if any are used
```

No other files are allowed in an add-on directory. Top-level files such as this README and directories starting with `.` are ignored. The manifest contract is in Andaru's [add-ons design](https://github.com/andaru-project/andaru/blob/main/docs/superpowers/specs/2026-11-27-addons-design.md).

## Adding or updating an add-on

1. Pin `runtime.image` to the multi-arch index digest (`<registry>/<repo>@sha256:…`). It must cover `linux/amd64` and `linux/arm64`.
2. Set `runtime.imageTag` to the upstream tag that resolves to that digest today. If the image has no release tag, repeat the digest.
3. Bump `version`, update `application.version` and add a `CHANGELOG.md` entry.
4. Check it locally:

   ```sh
   go run github.com/andaru-project/andaru/cmd/andaru-addon-lint@main -registry . <slug>
   ```

5. Open a pull request. CI runs the same lint on the whole catalog and the registry check on the add-ons you changed.

## Publishing

Every push to `main` validates the catalog again, then writes `catalog.json`: each file's path, size and SHA-256, plus a serial that only goes up. It signs that file into `catalog.json.sig` and publishes both, with the add-on files, to GitHub Pages. The signing key is available only to the `catalog-signing` environment on `main`. Appliances refuse an index whose signature doesn't verify, whose serial is lower than the one they already hold, or that lists a file whose hash doesn't match.
