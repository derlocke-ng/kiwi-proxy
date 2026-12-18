#!/usr/bin/env bash
# verify-tag.sh TAG — may this tag be published? The checks release.yml makes
# before a release (that file stays identical to kiwi-updater's template, so the
# checks are repeated here, not shared from there), for images.yml to make
# before it gets the right to push packages:
#
#   - TAG is a release tag kiwi installs (vX.Y.Z)
#   - it is an annotated tag, signed by a key in .github/allowed_signers
#   - kiwi.manifest at that tag says the same version
#   - the checkout being built IS that tag's commit
#
# Runs offline, with no publication: tests/unit/test_verify_tag.py drives it
# against a throwaway repository and key.
set -euo pipefail
TAG="${1:?usage: verify-tag.sh TAG}"
release_re='^v[0-9]+(\.[0-9]+){0,3}$'
fail() { echo "verify-tag: $*" >&2; exit 1; }

grep -qE "$release_re" <<<"$TAG" || fail "$TAG is not a release tag"
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || fail "no tag $TAG here"
[[ "$(git cat-file -t "refs/tags/$TAG")" == tag ]] || fail "$TAG is a lightweight tag"
[[ -s .github/allowed_signers ]] || fail ".github/allowed_signers is missing"
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=.github/allowed_signers \
    verify-tag "$TAG" >/dev/null 2>&1 || fail "$TAG is not signed by a key in .github/allowed_signers"

version="$(git show "refs/tags/$TAG:kiwi.manifest" | sed -n 's/^VERSION=//p' | head -1 | tr -d '[:cntrl:]' | sed 's/[[:space:]]*$//')"
[[ "${TAG#v}" == "$version" ]] || fail "the tag is $TAG, kiwi.manifest says VERSION=$version"
[[ "$(git rev-parse HEAD)" == "$(git rev-parse "refs/tags/$TAG^{commit}")" ]] \
    || fail "the checkout is not $TAG's commit"
echo "verify-tag: $TAG is signed, says $version, and is what is checked out"
