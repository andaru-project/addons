#!/bin/sh
# check.sh: checks what the add-on's script tests cannot, with Vector from the image the manifest pins.
#
#   - Vector accepts what the render script writes for each fixture, data/test-*.json: vector validate builds every
#     component, the journald source with the image's journalctl among them, with the credentials read from
#     placeholder files and the CA files replaced by real certificates. Health checks are skipped, and warnings
#     allowed: CI has no destinations to reach, and the Elasticsearch sink warns when it cannot ask for its version;
#   - the andaru_logs transform keeps each source's entries and drops the others, and andaru_otlp writes an OTLP log
#     record: sources.test.yaml's unit tests, on data/test-all.json, which selects every source and has an OTLP
#     destination.
#
# It needs jq, openssl, podman and andaru-addon-script: ADDON_SCRIPT is the command that runs it.
#
#   ADDON_SCRIPT="go run github.com/andaru-project/andaru/cmd/andaru-addon-script@<commit>" sh vector/check.sh
set -eu
cd "$(dirname "$0")"
: "${ADDON_SCRIPT:=andaru-addon-script}"
image=$(jq -er .runtime.image manifest.json)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0

# render FIXTURE: runs render on data/FIXTURE.json and prints its files as JSON.
render() {
	jq -n '{job: "render", entry: "scripts/vector.star", context: ($ctx | fromjson), files: {}}' \
		--arg ctx "$(cat "data/$1.json")" >"$work/request.json"
	for f in scripts/*.star data/*; do
		jq --arg p "$f" --rawfile c "$f" '.files[$p] = $c' "$work/request.json" >"$work/next.json"
		mv "$work/next.json" "$work/request.json"
	done
	$ADDON_SCRIPT <"$work/request.json" | jq -e 'if .errors then error(.errors | tostring) else .files end'
}

for fixture in data/test-*.json; do
	name=$(basename "$fixture" .json)
	dir="$work/$name"
	mkdir -p "$dir/settings" "$dir/secrets" "$dir/data"
	render "$name" >"$dir/files.json"
	for f in $(jq -r 'keys[]' "$dir/files.json"); do
		jq -jr --arg f "$f" '.[$f]' "$dir/files.json" >"$dir/settings/$f"
	done
	for ca in "$dir"/settings/ca-*.pem; do
		if [ -e "$ca" ]; then
			openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=ca \
				-keyout /dev/null -out "$ca" 2>/dev/null
		fi
	done
	for credential in $(jq -r '.settings | keys[] | select(startswith("credential"))' "$fixture"); do
		echo placeholder >"$dir/secrets/andaru-addon-vector-$credential.secret"
	done
	chmod -R a+rwX "$dir"
	run="podman run --rm -v $dir/settings:/run/andaru/settings:ro,z -v $dir/secrets:/run/andaru/secrets:ro,z -v $dir/data:/var/lib/vector:z"
	if ! $run "$image" validate --skip-healthchecks \
		--config-yaml /run/andaru/settings/vector.yaml --config-yaml /run/andaru/settings/custom.yaml; then
		echo "Vector refused what the render script writes for $fixture" >&2
		status=1
	else
		echo "ok $fixture"
	fi
	if [ "$name" = test-all ]; then
		cp sources.test.yaml "$dir/tests.yaml"
		if ! $run -v "$dir/tests.yaml:/tests.yaml:ro,z" "$image" test /run/andaru/settings/vector.yaml /tests.yaml; then
			echo "the andaru_logs transform failed sources.test.yaml for $fixture" >&2
			status=1
		fi
	fi
done
exit $status
