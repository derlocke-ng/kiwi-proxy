#!/usr/bin/env bash
# notice-check.sh — is ui/notice.py still kiwi-template's kit notice?
#
# This app carries one widget of the kit, the notice bar, as a copy. It is
# changed in kiwi-template and copied here; run this when copying it, and in CI.
#
#   tools/notice-check.sh                    against the newest kiwi-template release
#   tools/notice-check.sh v0.1.6             against that release
#   tools/notice-check.sh ../kiwi-template   against a local checkout, as it is
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mine=src/kiwi_proxy/ui/notice.py
from="${1:-}"
tmp=""
trap '[[ -n $tmp ]] && rm -rf "$tmp"' EXIT
if [[ -d $from ]]; then
    src="$from"
else
    tmp="$(mktemp -d)"
    url=https://github.com/derlocke-ng/kiwi-template.git
    tag="${from:-$(git ls-remote --tags --refs "$url" 'v*' | sed 's|.*refs/tags/||' | sort -V | tail -1)}"
    git clone -q --depth 1 --branch "$tag" "$url" "$tmp"
    src="$tmp"
    from="kiwi-template $tag"
fi
theirs="$src/src/kiwi_template/kit/notice.py"
[[ -f $theirs ]] || { echo "notice-check: no kit notice in $src" >&2; exit 1; }
if ! diff -q "$theirs" "$mine" >/dev/null; then
    echo "notice-check: $mine differs from ${from}'s kit/notice.py:" >&2
    { diff -u "$theirs" "$mine" || true; } | head -40 >&2
    echo "  change it in kiwi-template, then copy it here" >&2
    exit 1
fi
echo "notice-check: ok ($mine is ${from}'s)"
