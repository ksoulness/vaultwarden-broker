#!/usr/bin/env sh
# 30 second mock demo: no config, no credentials, no network.
set -eu
repo="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$repo"
PYTHONPATH="$repo/src${PYTHONPATH:+:$PYTHONPATH}" python -m vaultbroker.cli demo
