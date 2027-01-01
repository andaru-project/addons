#!/bin/sh
# check.sh: checks what the add-on's script tests cannot, with HAProxy from the image the manifest pins.
#
#   - HAProxy's keyword dumps still match data/fetches.txt and data/acls.txt, which the condition catalog is checked
#     against;
#   - the manifest's condition properties, and their English in i18n/en.json, are those scripts/fields.star generates
#     from the catalog;
#   - HAProxy accepts what the render script writes for each fixture, data/test-*.json, with plain listeners in place
#     of the descriptors Andaru passes.
#
# It needs jq, openssl, podman, unshare and andaru-addon-script: ADDON_SCRIPT is the helper program's path (see
# .github/addon-script.sh).
#
#   GOBIN=/var/tmp/bin go install github.com/andaru-project/andaru/cmd/andaru-addon-script@<commit>
#   ADDON_SCRIPT=/var/tmp/bin/andaru-addon-script sh haproxy/check.sh
#   sh haproxy/check.sh update   # also rewrites the dumps, the manifest's condition properties and their English
set -eu
cd "$(dirname "$0")"
image=$(jq -er .runtime.image manifest.json)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0

# script ENTRY FIXTURE: runs ENTRY's render on data/FIXTURE.json, or on an empty context, and prints its files as JSON.
script() {
	jq -n '{job: "render", entry: $entry, context: (if $ctx == "" then {} else ($ctx | fromjson) end), files: {}}' \
		--arg entry "$1" --arg ctx "$(if [ -n "$2" ]; then cat "data/$2.json"; fi)" >"$work/request.json"
	for f in scripts/*.star data/*; do
		jq --arg p "$f" --rawfile c "$f" '.files[$p] = $c' "$work/request.json" >"$work/next.json"
		mv "$work/next.json" "$work/request.json"
	done
	sh ../.github/addon-script.sh "$work/request.json" | jq -e 'if .errors then error(.errors | tostring) else .files end'
}

# Both dumps are collected and checked before either replaces the committed one.
for dump in fetches:-dKsmp:sample acls:-dKacl:ACL; do
	name=${dump%%:*}
	flags=${dump#*:}
	# HAProxy exits 2 after a dump, so its output is what tells a dump from a failed run.
	podman run --rm "$image" haproxy "${flags%%:*}" -q -c -f /dev/null >"$work/$name.txt" || true
	if ! head -n 1 "$work/$name.txt" | grep -q "^# List of registered ${flags#*:}"; then
		echo "could not collect HAProxy's $name dump from $image" >&2
		exit 1
	fi
done
for name in fetches acls; do
	if [ "${1:-}" = update ]; then
		cp "$work/$name.txt" "data/$name.txt"
	elif ! diff -u "data/$name.txt" "$work/$name.txt"; then
		echo "HAProxy's $name dump changed: run check.sh update, then offer or exclude each new fetch in data/conditions.json" >&2
		status=1
	fi
done

script scripts/fields.star "" >"$work/fields.json"
conditions='(.properties[] | select(.name == $list) | .items[] | select(.name == "conditions") | .items)'
for kind in http tcp; do
	list=${kind}Rules
	if ! jq -e --arg list "$list" "$conditions" manifest.json >/dev/null; then
		echo "manifest.json has no conditions list under $list: restore it, with its items, before checking" >&2
		exit 1
	fi
	if [ "${1:-}" = update ]; then
		jq --arg list "$list" --argjson items "$(jq ".[\"$kind.json\"] | fromjson" "$work/fields.json")" \
			"$conditions = \$items" manifest.json >"$work/manifest.json"
		cp "$work/manifest.json" manifest.json
	else
		jq -S ".[\"$kind.json\"] | fromjson" "$work/fields.json" >"$work/want.json"
		jq -S --arg list "$list" "$conditions" manifest.json >"$work/have.json" || true
		if ! diff -u "$work/have.json" "$work/want.json"; then
			echo "the manifest's $list conditions differ from what scripts/fields.star generates: run check.sh update" >&2
			status=1
		fi
	fi
done

# The conditions' texts are i18n keys: their English, from data/conditions.json, is in i18n/en.json.
jq '.["en.json"] | fromjson' "$work/fields.json" >"$work/texts.json"
if [ "${1:-}" = update ]; then
	jq -s '.[0] + .[1]' i18n/en.json "$work/texts.json" >"$work/en.json"
	cp "$work/en.json" i18n/en.json
elif ! jq -e -s '.[1] as $want | .[0] as $have | all($want | keys[]; $have[.] == $want[.])' i18n/en.json "$work/texts.json" >/dev/null; then
	echo "i18n/en.json differs from the conditions' texts scripts/fields.star generates: run check.sh update" >&2
	status=1
fi

mkdir -p "$work/visitor-pages"
# File placeholders let HAProxy parse the configured log formats; the built firewall supplies the real pages.
printf '<!doctype html><title>Test</title>\n' >"$work/visitor-pages/ban.html"
cp "$work/visitor-pages/ban.html" "$work/visitor-pages/captcha.html"
for fixture in data/test-*.json; do
	name=$(basename "$fixture" .json)
	mkdir -p "$work/$name/settings" "$work/$name/certs"
	script scripts/haproxy.star "$name" >"$work/$name/files.json"
	for f in $(jq -r 'keys[]' "$work/$name/files.json"); do
		jq -jr --arg f "$f" '.[$f]' "$work/$name/files.json" >"$work/$name/settings/$f"
	done
	# Descriptors exist only in the master Andaru starts; HAProxy -c gets a listener on loopback for each.
	sed -E -i 's/quic\+fd@([0-9]+)/quic4@127.0.0.1:2\1/g; s/fd@([0-9]+)/127.0.0.1:2\1/g' "$work/$name/settings/haproxy.cfg"
	for id in $(jq -r '.certificates[].id' "$fixture"); do
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=$id.example.com" \
			-keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
		cat "$work/cert.pem" "$work/key.pem" >"$work/$name/certs/cert-$id.pem"
	done
	chmod -R a+rX "$work/$name"
	if ! podman run --rm -v "$work/$name/settings:/run/andaru/settings:ro,z" -v "$work/$name/certs:/run/andaru/certs:ro,z" \
		-v "$work/visitor-pages:/run/andaru/pfblockerng-pages:ro,z" \
		"$image" haproxy -c -f /run/andaru/settings/haproxy.cfg; then
		echo "HAProxy refused what the render script writes for $fixture" >&2
		status=1
	else
		echo "ok $fixture"
	fi
done
exit $status
