#!/bin/sh
# addon-script.sh REQUEST: runs andaru-addon-script on the JSON request in file REQUEST and prints its answer, or its
# failure on standard error. The helper reads its request from /run/in and writes to /run/out and /run/err, which
# Andaru binds in its sandbox; here an unprivileged user and mount namespace binds them over a private /run.
#
# ADDON_SCRIPT is the helper program (default: andaru-addon-script). Install it first rather than `go run` it: the
# private /run hides the host's resolver configuration, so go cannot download modules inside the namespace.
set -eu
: "${ADDON_SCRIPT:=andaru-addon-script}"
request=$(realpath "$1")
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
touch "$dir/out" "$dir/err"
status=0
# shellcheck disable=SC2016 # expanded by the inner shell
unshare --mount --map-root-user sh -c '
	set -e
	mount -t tmpfs tmpfs /run
	touch /run/in /run/out /run/err
	mount --bind -o ro "$1" /run/in
	mount --bind "$2/out" /run/out
	mount --bind "$2/err" /run/err
	exec "$3"' sh "$request" "$dir" "$ADDON_SCRIPT" || status=$?
cat "$dir/err" >&2
cat "$dir/out"
exit "$status"
