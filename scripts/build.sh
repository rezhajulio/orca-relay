#!/bin/sh
# Build and start the stack, updating the relay pin to the latest Orca
# desktop release first. Safe to re-run: scripts/update-relay-pin.sh is a
# no-op when the pin is already latest, and `docker compose up -d --build`
# only rebuilds/restarts what changed. Volumes (.env, auth_data, relay_data)
# are preserved. Extra arguments are passed to `docker compose up`.
#   scripts/build.sh
set -eu
cd "$(dirname "$0")/.."

scripts/update-relay-pin.sh
docker compose up -d --build "$@"
echo "Stack up. Check: docker compose logs relay | grep '\"ready\":true'"
