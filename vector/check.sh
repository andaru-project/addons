#!/bin/sh
# check.sh: checks what the add-on's script tests cannot, with Vector from the image the manifest pins.
#
#   - Vector accepts what the render script writes for each fixture, data/test-*.json: vector validate builds every
#     component, the journald source with the image's journalctl among them, with the credentials read from
#     placeholder files and each certificate the fixture places a real one. Health checks are skipped, and warnings
#     allowed: CI has no destinations to reach, and the Elasticsearch sink warns when it cannot ask for its version;
#   - the andaru_logs transform keeps each source's entries and drops the others, and andaru_otlp writes an OTLP log
#     record: sources.test.yaml's unit tests, on data/test-all.json, which selects every source and has an OTLP
#     destination;
#   - the manifest's command deletes the disk buffers no sink names any more, and only those;
#   - the journald sources, the box's journal and the firewall log's namespace, each resume from their checkpoint across
#     reboots: Vector, started with the manifest's command and restarted on journals of two earlier boots, sends each
#     entry once, those written while it was stopped included;
#   - the manifest's command deletes the firewall log's checkpoint once that source is not selected.
#
# It needs jq, openssl, podman, systemd-journal-remote, unshare and andaru-addon-script: ADDON_SCRIPT is the helper
# program's path (see .github/addon-script.sh), and JOURNAL_REMOTE the systemd-journal-remote program.
#
#   GOBIN=/var/tmp/bin go install github.com/andaru-project/andaru/cmd/andaru-addon-script@<commit>
#   ADDON_SCRIPT=/var/tmp/bin/andaru-addon-script sh vector/check.sh
set -eu
cd "$(dirname "$0")"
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
	sh ../.github/addon-script.sh "$work/request.json" | jq -e 'if .errors then error(.errors | tostring) else .files end'
}

for fixture in data/test-*.json; do
	name=$(basename "$fixture" .json)
	dir="$work/$name"
	mkdir -p "$dir/settings" "$dir/secrets" "$dir/certs" "$dir/data"
	render "$fixture" >"$dir/files.json"
	for f in $(jq -r 'keys[]' "$dir/files.json"); do
		jq -jr --arg f "$f" '.[$f]' "$dir/files.json" >"$dir/settings/$f"
	done
	for cert in $(jq -r '.certificates[].files | keys[]' "$fixture"); do
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=ca \
			-keyout /dev/null -out "$dir/certs/$cert" 2>/dev/null
	done
	for secret in $(jq -r '.secrets[].file' "$fixture"); do
		echo placeholder >"$dir/secrets/$(basename "$secret")"
	done
	chmod -R a+rwX "$dir"
	run="podman run --rm -v $dir/settings:/run/andaru/settings:ro,z -v $dir/secrets:/run/andaru/secrets:ro,z"
	run="$run -v $dir/certs:/run/andaru/certs:ro,z -v $dir/data:/var/lib/vector:z"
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

# The restart check runs the render of test-minimal with the manifest's command, its one HTTP destination a receiver:
# another Vector, which writes each entry's message to a file. The two share a network namespace, held by a third
# container while the shipper stops and starts. Each entry is written to both journals, in boot a or b, neither of
# them the host's, so only --merge lets Vector read them. The first start reads from now on, so the entries are dated
# in 2100. Each step waits for an event, never for a time: a wait gives up only when what it waits for never happens.
dir="$work/restart"
machine=0123456789abcdef0123456789abcdef
mkdir -p "$dir/settings" "$dir/receiver" "$dir/data" "$dir/out" "$dir/journal/$machine" "$dir/journal/$machine.firewall"
echo "$machine" >"$dir/machine-id"
jq '.settings.destinations[0].address = "http://127.0.0.1:8080/" | .settings.sources = ["firewall", "andaru"]' data/test-minimal.json >"$work/restart.json"
render "$work/restart.json" >"$dir/files.json"
for f in $(jq -r 'keys[]' "$dir/files.json"); do
	jq -jr --arg f "$f" '.[$f]' "$dir/files.json" >"$dir/settings/$f"
done
printf '%s\n' 'data_dir: /tmp' 'sources:' \
	'  in: {type: http_server, address: "127.0.0.1:8080", decoding: {codec: json}}' 'sinks:' \
	'  out: {type: file, inputs: [in], path: /out/out.log, encoding: {codec: text}}' >"$dir/receiver/receiver.yaml"
command=$(jq -r '.runtime.command | @sh' manifest.json)

# entry NAME BOOT SECOND FIELDS JOURNAL: adds an entry to JOURNAL, of boot BOOT (one hex digit), SECOND seconds into 2100,
# with FIELDS, a printf format that takes NAME.
entry() {
	# shellcheck disable=SC2059 # FIELDS is a format
	printf "__REALTIME_TIMESTAMP=%d000000\n__MONOTONIC_TIMESTAMP=%d000000\n_BOOT_ID=%s\n$4\n\n" \
		$((4102444800 + $3)) "$3" "$(printf "%032d" 0 | tr 0 "$2")" "$1" |
		"$JOURNAL_REMOTE" -o "$dir/journal/$5/system.journal" - >/dev/null
}
# append NAME BOOT SECOND: adds the entry "box NAME" to the box's journal and "firewall NAME" to the firewall log's.
append() {
	entry "$@" '_UID=0\nSYSLOG_IDENTIFIER=andaru-engine\nMESSAGE=box %s' "$machine"
	entry "$@" '_NAMESPACE=firewall\n_SYSTEMD_UNIT=andaru-firewall-log.service\nMESSAGE=firewall %s' "$machine.firewall"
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
# received NAME: the receiver has written both journals' entries NAME.
received() { grep -qx "box $1" "$dir/out/out.log" && grep -qx "firewall $1" "$dir/out/out.log"; }
# checkpointed N: each checkpoint is its journal's Nth entry.
checkpointed() { grep -q ";i=$1;" "$dir/data/journal/checkpoint.txt" && grep -q ";i=$1;" "$dir/data/andaru_firewall_journal/checkpoint.txt"; }
trap 'podman rm -f -t 0 shipper-$$ receiver-$$ >/dev/null 2>&1; podman rm -f -t 0 net-$$ >/dev/null 2>&1; rm -rf "$work"' EXIT
podman run -d --name "net-$$" --entrypoint sleep "$image" infinity >/dev/null
podman run -d --name "receiver-$$" --network "container:net-$$" -v "$dir/receiver:/receiver:ro,z" -v "$dir/out:/out:z" \
	"$image" --config-yaml /receiver/receiver.yaml >/dev/null

# The command deletes, when Vector starts, each buffer directory that neither vector.yaml nor custom.yaml names: a
# changed recipient's (to_old_...) and a sink named before its recipient was in its name (to_plain). It keeps the live
# sink's and a custom sink's buffer, whatever its name.
live=$(sed -n 's/^  \(to_plain_[0-9a-f]*\):$/\1/p' "$dir/settings/vector.yaml")
printf '%s\n' 'sinks:' '  to_custom_0123abcd: {type: blackhole, inputs: [andaru_logs]}' >"$dir/settings/custom.yaml"
v2="$dir/data/buffer/v2"
mkdir -p "$v2/to_old_0123abcdef012345" "$v2/to_plain" "$v2/to_custom_0123abcd" "$v2/$live"
append A1 a 1
shipper
wait_for "A1 sent" received A1
if [ -z "$live" ] || [ "$(ls "$v2" | sort)" != "$(printf '%s\n' "$live" to_custom_0123abcd | sort)" ]; then
	echo "restart check: want only the buffers of $live and to_custom_0123abcd kept, got:" >&2
	ls "$v2" >&2
	status=1
fi
wait_for "A1 checkpointed" checkpointed 1
podman rm -f -t 2 "shipper-$$" >/dev/null
# A2 and B1 are written while Vector is stopped: the end of boot a and the start of boot b.
append A2 a 2
append B1 b 3
shipper
wait_for "B1 sent" received B1
# B2 is written while Vector runs, and read as it follows the journal.
append B2 b 4
wait_for "B2 sent" received B2
for log in box firewall; do
	if [ "$(grep "^$log " "$dir/out/out.log")" != "$(printf "$log %s\n" A1 A2 B1 B2)" ]; then
		echo "restart check: want $log A1, A2, B1 and B2 sent once each, got:" >&2
		cat "$dir/out/out.log" >&2
		status=1
	fi
done

# Without the Firewall source, the next start deletes its checkpoint, although a destination's address holds the source's
# name, and resumes the box's journal from its own.
podman rm -f -t 2 "shipper-$$" >/dev/null
jq '.settings.sources = ["andaru"] | .settings.destinations[0].address += "?andaru_firewall_journal"' "$work/restart.json" >"$work/without.json"
render "$work/without.json" | jq -jr '.["vector.yaml"]' >"$dir/settings/vector.yaml"
append B3 b 5
shipper
wait_for "B3 sent" grep -qx "box B3" "$dir/out/out.log"
if [ -e "$dir/data/andaru_firewall_journal" ] || grep -qx "firewall B3" "$dir/out/out.log" ||
	[ "$(grep "^box " "$dir/out/out.log")" != "$(printf 'box %s\n' A1 A2 B1 B2 B3)" ]; then
	echo "restart check: want the firewall log's checkpoint deleted, and only box B3 sent after it, got:" >&2
	cat "$dir/out/out.log" >&2
	status=1
fi
[ $status != 0 ] || echo "ok restart across boots"
exit $status
