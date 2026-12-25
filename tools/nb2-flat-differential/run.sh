#!/usr/bin/env bash
# Regenerate test/nb2/flat/differential/*.txt from the pinned bft-core oracle.
# usage: run.sh /path/to/bft-core-at-273bbc18e [go-binary]
set -euo pipefail
bft=${1:?bft-core checkout at the pinned commit}
go=${2:-go}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
test "$(git -C "$bft" rev-parse HEAD)" = 273bbc18e1dd66da6719b63a964ab24b8b3c1ee6
# Work in a disposable copy so that nothing in the caller's worktree is replaced or removed.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$bft" archive HEAD | tar -xf - -C "$tmp"
test ! -e "$tmp/reference/nativebridge/flat_differential_test.go"
cp "$here/flat_differential_test.go" "$tmp/reference/nativebridge/flat_differential_test.go"
bft=$tmp
mkdir -p "$repo/test/nb2/flat/differential"
(cd "$bft" && NB2_DIFF_OUT="$repo/test/nb2/flat/differential" "$go" test -count=1 ./reference/nativebridge -run '^TestFlatDifferentialCorpus$')
