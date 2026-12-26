#!/bin/sh
set -eu

exec docker run --rm -v anisette-state:/state -p 127.0.0.1:6969:6969 anisette:local "$@"
