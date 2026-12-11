#!/bin/sh
# Run the full unit-test suite for proxy-device-limit.
# Must run from this skill directory (imports assume `tool` is on path).
cd "$(dirname "$0")" || exit 1
python3 -m unittest discover -s tests -v "$@"
