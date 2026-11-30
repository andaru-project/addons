#!/bin/sh
# collect-catalog.sh DEST: copies each add-on's catalog files (manifest.json, icon.svg, CHANGELOG.md and i18n/) to
# DEST. An add-on directory may also hold the sources of its image, which are not part of the catalog, and a
# directory without manifest.json is not in the catalog yet.
set -eu
dest=$1
mkdir -p "$dest"
for d in */; do
	slug=${d%/}
	if [ -L "$slug" ]; then
		echo "$slug: add-on directories must not be symlinks" >&2
		exit 1
	fi
	[ -f "$slug/manifest.json" ] || continue
	mkdir -p "$dest/$slug"
	for f in manifest.json icon.svg CHANGELOG.md i18n; do
		if [ -e "$slug/$f" ] || [ -L "$slug/$f" ]; then cp -R "$slug/$f" "$dest/$slug/"; fi
	done
done
