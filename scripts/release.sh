#!/usr/bin/env bash
# Prepare a release: bump the workspace version, commit, and create the tag.
# Usage: scripts/release.sh X.Y.Z[-pre]   (a leading "v" is accepted)
# Nothing is pushed; the script prints the push command at the end.
set -euo pipefail

usage() { echo "usage: mise run release X.Y.Z[-pre]" >&2; exit 2; }
die() { echo "release: $*" >&2; exit 1; }

[ $# -eq 1 ] || usage
version="${1#v}"
tag="v${version}"

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || die "'$1' is not a version like 1.2.3 or 1.2.3-rc.1"

cd "$(git rev-parse --show-toplevel)"

branch="$(git symbolic-ref --short -q HEAD || true)"
[ "$branch" = "main" ] || die "releases are cut from main (on '${branch:-detached HEAD}')"
if ! git diff --quiet || ! git diff --cached --quiet; then
  die "uncommitted changes to tracked files; commit or stash them first"
fi
if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
  die "tag ${tag} already exists (delete it with: git tag -d ${tag})"
fi

current="$(awk '
  /^\[/ { in_pkg = ($0 == "[workspace.package]") }
  in_pkg && /^version[[:space:]]*=/ { gsub(/.*=[[:space:]]*"|".*/, ""); print; exit }
' Cargo.toml)"
[ -n "$current" ] || die "no version in [workspace.package] of Cargo.toml"
[ "$current" != "$version" ] || die "Cargo.toml is already at ${version}"

echo "Bumping ${current} -> ${version}"
awk -v v="$version" '
  /^\[/ { in_pkg = ($0 == "[workspace.package]") }
  in_pkg && !done && /^version[[:space:]]*=/ { print "version = \"" v "\""; done = 1; next }
  { print }
' Cargo.toml > Cargo.toml.tmp && mv Cargo.toml.tmp Cargo.toml

# Refresh Cargo.lock for the workspace crates only; dependencies stay pinned.
cargo update --workspace --quiet

built="$(cargo run --quiet -p vord-proxy --bin vord -- --version)"
[ "$built" = "vord ${version}" ] || die "vord --version printed '${built}', expected 'vord ${version}'"

git add Cargo.toml Cargo.lock
git commit --quiet -m "Release ${tag}"

# Sign the tag when git has a signing key configured, otherwise annotate it.
if git config --get user.signingkey >/dev/null; then
  git tag -s "$tag" -m "vord ${tag}"
else
  git tag -a "$tag" -m "vord ${tag}"
fi

echo
git log --oneline --decorate -1
echo
echo "Review the commit, then push to start the release workflow:"
echo "  git push origin main ${tag}"
