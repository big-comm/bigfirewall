#!/usr/bin/bash
# Extracts the translatable text into locale/bigfirewall.pot and merges it into
# every locale/<language>.po. Rust strings are marked with the tr! and ntr!
# macros of bigfirewall_core::translation.
set -euo pipefail
shopt -s nullglob

root=$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd -P)
cd "$root"
template=locale/bigfirewall.pot
mapfile -t sources < <(rg -l --sort path '\b(tr|ntr)!' crates --glob '*.rs')
xgettext --language=Rust --keyword='tr!' --keyword='ntr!:1,2' \
	--add-comments=Translators --add-location=file --from-code=UTF-8 \
	--package-name=bigfirewall \
	--msgid-bugs-address=https://github.com/big-comm/bigfirewall/issues \
	--output="$template" "${sources[@]}"
xgettext --join-existing --add-location=file --from-code=UTF-8 \
	--package-name=bigfirewall \
	--msgid-bugs-address=https://github.com/big-comm/bigfirewall/issues \
	--output="$template" \
	usr/share/applications/org.communitybig.bigfirewall.desktop \
	usr/share/polkit-1/actions/org.communitybig.bigfirewall.policy \
	usr/share/metainfo/org.communitybig.bigfirewall.metainfo.xml
for catalog in locale/*.po; do
	msgmerge --quiet --update --backup=none --add-location=file "$catalog" "$template"
done
