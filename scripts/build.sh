#!/bin/sh
# Build and start the stack at the pinned relay version in docker-compose.yml.
# The pin is not moved here: the relay shares its wire contract with the
# Orca desktop and mobile apps, so it moves together with them (see README
# "Upgrading"). To move it, run scripts/update-relay-pin.sh first.
# Safe to re-run: `docker compose up -d --build` only rebuilds/restarts what
# changed. Volumes (.env, auth_data, relay_data) are preserved. Extra
# arguments are passed to `docker compose up`.
#   scripts/build.sh
set -eu
cd "$(dirname "$0")/.."

docker compose up -d --build "$@"
echo "Stack up. Check: docker compose logs relay | grep '\"ready\":true'"
