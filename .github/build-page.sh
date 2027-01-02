#!/bin/sh
# build-page.sh CATALOG DEST: writes the web page of addons.andaru.io to DEST/index.html, with a card for each add-on
# of CATALOG (see collect-catalog.sh), and the license beside it. It fails when an add-on has no English for a text the
# page shows.
set -eu
catalog=$1
dest=$2
here=$(dirname "$0")
mkdir -p "$dest"
cards=$(mktemp)
trap 'rm -f "$cards"' EXIT
for m in "$catalog"/*/manifest.json; do
	slug=$(basename "$(dirname "$m")")
	icon=
	if [ -f "$catalog/$slug/icon.svg" ]; then icon=$slug/icon.svg; fi
	jq -er --arg slug "$slug" --arg icon "$icon" --slurpfile en "$catalog/$slug/i18n/en.json" '
		def text: .i18n as $k | $en[0][$k] // error("\($slug): no English for \($k)");
		def access($label): "            <p><strong>\($label)</strong></p>\n            <ul class=\"plain-list\">\n"
			+ (.reasons | map("              <li>\(text | @html)</li>\n") | add) + "            </ul>\n";
		"          <article class=\"card\">\n"
		+ (if $icon != "" then "            <img src=\"\($icon | @html)\" alt=\"\" width=\"40\" height=\"40\">\n" else "" end)
		+ "            <h3>\(.name | @html)</h3>\n"
		+ "            <p>\(.description | text | @html)</p>\n"
		+ "            <p>\(.application.name | @html) \(.application.version | @html) &middot; add-on \(.version | @html) &middot;\n"
		+ "              <a href=\"https://github.com/andaru-project/addons/tree/main/\($slug)\" target=\"_blank\" rel=\"noopener\">Source</a></p>\n"
		+ (if .systemAccess then .systemAccess | access("Privileged") else "" end)
		+ (if .journalAccess then .journalAccess | access("Reads every log on the firewall") else "" end)
		+ (if .pfblockerngAccess then .pfblockerngAccess | access("Asks pfBlockerNG about clients") else "" end)
		+ "          </article>"' "$m" >>"$cards"
done
grep -q "<!-- add-ons -->" "$here/page/index.html"
sed -e "/<!-- add-ons -->/r $cards" -e '/<!-- add-ons -->/d' "$here/page/index.html" >"$dest/index.html"
# .txt, or GitHub Pages offers it as a download.
cp "$here/../LICENSE" "$dest/LICENSE.txt"
