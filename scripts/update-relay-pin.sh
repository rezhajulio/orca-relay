#!/bin/sh
# Update the relay pin in docker-compose.yml to the latest Orca desktop release.
#   scripts/update-relay-pin.sh [--check] [--version vX.Y.Z]
#
# Idempotent: when the pin is already at the target version, the file is left
# untouched (no rewrite, no mtime change) and the script exits 0. Running it
# twice in a row is a no-op. With --check it exits 0 when up to date and 1
# when an update is available, without changing anything.
#
# How the pin is resolved (same rule as README "Upgrading"): the latest
# vMAJOR.MINOR.PATCH tag of stablyai/orca (android-* and other pre-release
# tags are excluded), and its peeled commit (refs/tags/<tag>^{}) as the
# checksum. BuildKit refuses to build if the tag stops pointing at it.
#
# Requires git and GNU sort (sort -V); runs on the Linux VPS and in CI.
# The build itself never floats: docker compose build always uses the pin
# in docker-compose.yml, so a given commit always builds the same image.
set -eu
cd "$(dirname "$0")/.."

UPSTREAM="https://github.com/stablyai/orca.git"
COMPOSE="docker-compose.yml"
check=0
version=""

usage() {
  echo "usage: $0 [--check] [--version vX.Y.Z]" >&2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --check) check=1 ;;
    --version)
      [ $# -ge 2 ] || { usage; exit 2; }
      version="$2"; shift ;;
    --version=*) version="${1#--version=}" ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
  shift
done

command -v git >/dev/null || { echo "git is required" >&2; exit 1; }
[ -f "$COMPOSE" ] || { echo "$COMPOSE not found" >&2; exit 1; }

current_tag=$(grep -o 'tag=v[0-9][0-9.]*' "$COMPOSE" | head -n 1 | cut -d= -f2)
current_sum=$(grep -o 'checksum=[0-9a-f]*' "$COMPOSE" | head -n 1 | cut -d= -f2)
[ -n "$current_tag" ] && [ -n "$current_sum" ] || {
  echo "could not parse the current relay pin from $COMPOSE" >&2; exit 1; }

if [ -z "$version" ]; then
  version=$(git ls-remote --tags "$UPSTREAM" 'refs/tags/v[0-9]*' \
    | awk '{ print $2 }' | sed 's|refs/tags/||' \
    | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1)
fi
case "$version" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "not a desktop release tag: $version" >&2; exit 1 ;;
esac

checksum=$(git ls-remote "$UPSTREAM" "refs/tags/${version}^{}" | awk '{ print $1 }')
if [ -z "$checksum" ]; then
  # Lightweight tag: no peeled commit, the tag itself is the commit.
  checksum=$(git ls-remote "$UPSTREAM" "refs/tags/${version}" | awk '{ print $1 }')
fi
[ -n "$checksum" ] || { echo "could not resolve $version on $UPSTREAM" >&2; exit 1; }

if [ "$version" = "$current_tag" ] && [ "$checksum" = "$current_sum" ]; then
  echo "relay pin already at latest: $version ($checksum)"
  exit 0
fi

if [ "$check" -eq 1 ]; then
  echo "relay pin update available: $current_tag -> $version ($checksum)"
  exit 1
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
# Note: \& in the replacement is a literal &, otherwise sed would expand
# a bare & to the whole matched text.
sed "s|tag=${current_tag}&checksum=${current_sum}|tag=${version}\\&checksum=${checksum}|" \
  "$COMPOSE" > "$tmp"
grep -q "tag=${version}&checksum=${checksum}" "$tmp" || {
  echo "failed to rewrite the relay pin in $COMPOSE" >&2; exit 1; }
# Overwrite in place: mktemp files are 0600 and mv would change the mode.
cat "$tmp" > "$COMPOSE"
trap - EXIT
echo "updated relay pin: $current_tag -> $version ($checksum)"
