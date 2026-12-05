#!/bin/sh
# check.sh: checks what the add-on's script tests cannot, with Vector from the image the manifest pins.
#
#   - Vector accepts what the render script writes for each fixture, data/test-*.json, and for test-all with a disk
#     buffer on every destination, and ignores none of it: vector validate builds every component, the journald source
#     with the image's journalctl among them, with the credentials read from placeholder files and the CA files
#     replaced by real certificates. Health checks are skipped, and other warnings allowed: CI has no destinations to
#     reach, and the Elasticsearch sink warns when it cannot ask for its version;
#   - the andaru_logs transform keeps each source's entries and drops the others, and andaru_otlp writes an OTLP log
#     record: sources.test.yaml's unit tests, on data/test-all.json, which selects every source and has an OTLP
#     destination;
#   - the journald source resumes from its checkpoint across reboots: Vector, started with the manifest's command and
#     restarted on a journal of two earlier boots, sends each entry once from its first start on, the one read but not
#     yet sent when it stopped included.
#
# It needs jq, openssl, podman, systemd-journal-remote and andaru-addon-script: ADDON_SCRIPT is the command that runs
# it, and JOURNAL_REMOTE the systemd-journal-remote program.
#
#   ADDON_SCRIPT="go run github.com/andaru-project/andaru/cmd/andaru-addon-script@<commit>" sh vector/check.sh
set -eu
cd "$(dirname "$0")"
: "${ADDON_SCRIPT:=andaru-addon-script}"
: "${JOURNAL_REMOTE:=/usr/lib/systemd/systemd-journal-remote}"
image=$(jq -er .runtime.image manifest.json)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
status=0

# render FIXTURE: runs render on the context in file FIXTURE and prints its files as JSON.
render() {
	jq -n '{job: "render", entry: "scripts/vector.star", context: ($ctx | fromjson), files: {}}' \
		--arg ctx "$(cat "$1")" >"$work/request.json"
	for f in scripts/*.star data/*; do
		jq --arg p "$f" --rawfile c "$f" '.files[$p] = $c' "$work/request.json" >"$work/next.json"
		mv "$work/next.json" "$work/request.json"
	done
	$ADDON_SCRIPT <"$work/request.json" | jq -e 'if .errors then error(.errors | tostring) else .files end'
}

# test-disk is test-all with a disk buffer on every destination, so that every sink has acknowledgements.
jq '.settings.destinations[].bufferSize = 512' data/test-all.json >"$work/test-disk.json"
for fixture in data/test-*.json "$work/test-disk.json"; do
	name=$(basename "$fixture" .json)
	dir="$work/$name"
	mkdir -p "$dir/settings" "$dir/secrets" "$dir/data"
	render "$fixture" >"$dir/files.json"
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
	# Vector only warns about a field it ignores, such as acknowledgements in the wrong place.
	if ! $run "$image" validate --skip-healthchecks --config-yaml /run/andaru/settings/vector.yaml \
		--config-yaml /run/andaru/settings/custom.yaml >"$dir/validate.log" 2>&1 ||
		grep -q 'is ignored' "$dir/validate.log"; then
		cat "$dir/validate.log" >&2
		echo "Vector refused or ignored what the render script writes for $fixture" >&2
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

# The restart check runs test-minimal's render with the manifest's command, its one HTTP destination moved to a
# receiver: another Vector, which writes each entry's message to a file. The two share a network namespace, held by a
# third container while they stop and start. Each entry is a firewall (kernel) message of boot a or b, neither of them
# the host's. Each step waits for an event, never for a time: a wait gives up only when what it waits for never
# happens.
dir="$work/restart"
machine=0123456789abcdef0123456789abcdef
mkdir -p "$dir/settings" "$dir/receiver" "$dir/data" "$dir/out" "$dir/journal/$machine"
echo "$machine" >"$dir/machine-id"
sed 's|http://192.0.2.20:8080/ingest|http://127.0.0.1:8080/|' "$work/test-minimal/settings/vector.yaml" \
	>"$dir/settings/vector.yaml"
cp "$work/test-minimal/settings/custom.yaml" "$dir/settings/"
printf '%s\n' 'data_dir: /tmp' 'sources:' \
	'  in: {type: http_server, address: "127.0.0.1:8080", decoding: {codec: json}}' 'sinks:' \
	'  out: {type: file, inputs: [in], path: /out/out.log, encoding: {codec: text}}' >"$dir/receiver/receiver.yaml"
command=$(jq -r '.runtime.command | @sh' manifest.json)

# append NAME BOOT SECOND: adds the firewall entry "andaru NAME" of boot BOOT (one hex digit), SECOND seconds into 2026.
append() {
	printf '__REALTIME_TIMESTAMP=%d000000\n__MONOTONIC_TIMESTAMP=%d000000\n_BOOT_ID=%s\n_TRANSPORT=kernel\nMESSAGE=andaru %s\n\n' \
		$((1767225600 + $3)) "$3" "$(printf "%032d" 0 | tr 0 "$2")" "$1" |
		"$JOURNAL_REMOTE" -o "$dir/journal/$machine/system.journal" - >/dev/null
	chmod -R a+rwX "$dir"
}
# wait_for WHAT COMMAND...: runs COMMAND until it succeeds; if it never does, the check fails.
wait_for() {
	what=$1
	shift
	tries=0
	until "$@" >/dev/null 2>&1; do
		tries=$((tries + 1))
		if [ $tries -gt 120 ]; then
			echo "restart check: $what never happened" >&2
			for c in shipper receiver; do podman logs "$c-$$" 2>&1 | tail -20 >&2 || true; done
			exit 1
		fi
		sleep 1
	done
}
shipper() {
	eval "set -- $command"
	entrypoint=$1
	shift
	podman run -d --name "shipper-$$" --network "container:net-$$" -v "$dir/settings:/run/andaru/settings:ro,z" \
		-v "$dir/journal:/var/log/journal:ro,z" -v "$dir/machine-id:/etc/machine-id:ro,z" \
		-v "$dir/data:/var/lib/vector:z" --entrypoint "$entrypoint" "$image" "$@" >/dev/null
}
receiver() {
	podman run -d --name "receiver-$$" --network "container:net-$$" -v "$dir/receiver:/receiver:ro,z" \
		-v "$dir/out:/out:z" "$image" --config-yaml /receiver/receiver.yaml >/dev/null
}
stop() { podman rm -f -t 2 "$1-$$" >/dev/null; }
received() { grep -qx "andaru $1" "$dir/out/out.log"; }
# checkpointed N: the checkpoint is the journal's Nth entry.
checkpointed() { grep -q ";i=$1;" "$dir/data/journal/checkpoint.txt"; }
# sending: an entry has reached the destination's sink since the shipper started, so the journald source has handed
# it on, past where a checkpoint without acknowledgements moves.
sending() {
	podman exec "shipper-$$" bash -c \
		'exec 3<>/dev/tcp/127.0.0.1/9598; printf "GET /metrics HTTP/1.0\r\n\r\n" >&3; cat <&3' |
		grep -q 'component_received_events_total{.*component_id="to_plain".*} [1-9]'
}
trap 'podman rm -f -t 0 shipper-$$ receiver-$$ >/dev/null 2>&1; podman rm -f -t 0 net-$$ >/dev/null 2>&1; rm -rf "$work"' EXIT
podman run -d --name "net-$$" --entrypoint sleep "$image" infinity >/dev/null

# A0 is in the journal before the first start: the command's checkpoint makes Vector start after it.
append A0 a 1
shipper
wait_for "the first checkpoint" checkpointed 1
# A1 is read while the destination is down, and the box reboots before it is sent: nothing was ever sent.
append A1 a 2
wait_for "A1 sending" sending
stop shipper
append A2 a 3
receiver
shipper
wait_for "A2 sent" received A2
wait_for "A2 checkpointed" checkpointed 3
stop shipper
append B1 b 4
shipper
wait_for "B1 sent" received B1
if [ "$(cat "$dir/out/out.log")" != "$(printf 'andaru %s\n' A1 A2 B1)" ]; then
	echo "restart check: want A1, A2 and B1 sent once each, got:" >&2
	cat "$dir/out/out.log" >&2
	status=1
else
	echo "ok restart across boots"
fi
exit $status
