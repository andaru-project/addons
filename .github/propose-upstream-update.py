"""Prepare the manifest and release notes for one upstream upgrade."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess


VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
TAG_FORMATS = {"haproxy": "{}", "tailscale": "v{}", "vector": "{}-debian"}


def version_key(version):
    if not re.fullmatch(VERSION, version):
        raise ValueError(f"Expected a three-part release version, got {version!r}")
    return tuple(map(int, version.split(".")))


def upstream_version(slug, image, current):
    if slug == "tailscale":
        # The stable feed distinguishes published container builds from other packages.
        feed = subprocess.check_output(
            ["curl", "-fsSL", "--max-time", "30", "--retry", "2", "--retry-max-time", "30",
             "https://pkgs.tailscale.com/stable/?mode=json"]
        )
        return json.loads(feed)["ContainersVersion"]

    tags = subprocess.check_output(["oras", "repo", "tags", image], text=True, timeout=90)
    pattern = TAG_FORMATS[slug].format(f"({VERSION})")
    versions = [match[1] for tag in tags.splitlines() if (match := re.fullmatch(pattern, tag))]
    if slug == "haproxy":
        # Follow the catalog's current maintenance series.
        series = current.rsplit(".", 1)[0] + "."
        versions = [version for version in versions if version.startswith(series)]
    if not versions:
        raise ValueError(f"No tags found in the supported channel for {image}")
    return max(versions, key=version_key)


def propose(slug):
    path = Path(slug, "manifest.json")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    current = manifest["application"]["version"]
    current_version = version_key(current)
    tag_format = TAG_FORMATS[slug]
    runtime = manifest["runtime"]
    if runtime["imageTag"] != tag_format.format(current):
        raise ValueError(f"{slug}: unexpected catalog tag {runtime['imageTag']!r}")

    image = runtime["image"].split("@", 1)[0]
    version = upstream_version(slug, image, current)
    if version_key(version) <= current_version:
        print(f"{slug}: catalog {current} is up to date (upstream {version})")
        return

    tag = tag_format.format(version)
    descriptor = subprocess.check_output(
        ["oras", "manifest", "fetch", "--descriptor", f"{image}:{tag}"], timeout=90
    )
    digest = json.loads(descriptor)["digest"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError(f"{image}:{tag}: registry returned an invalid digest")

    major, minor, patch = version_key(manifest["version"])
    addon_version = f"{major}.{minor}.{patch + 1}"
    manifest["version"] = addon_version
    manifest["application"]["version"] = version
    runtime["imageTag"] = tag
    runtime["image"] = f"{image}@{digest}"

    changelog = path.with_name("CHANGELOG.md")
    previous = changelog.read_text(encoding="utf-8") if changelog.exists() else ""
    changelog.write_text(
        f"# {addon_version}\n\n{manifest['application']['name']} {version}.\n\n" + previous,
        encoding="utf-8",
    )
    path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{slug}: {current} -> {version} ({image}:{tag}@{digest})")
    return version, digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("slug", choices=TAG_FORMATS)
    proposal = propose(parser.parse_args().slug)
    if proposal and "GITHUB_OUTPUT" in os.environ:
        version, digest = proposal
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
            print(f"version={version}", file=outputs)
            print(f"digest={digest}", file=outputs)
