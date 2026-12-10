#!/bin/sh
# Unit test of the firewall extension: links src/extension/firewall/firewall.c against a few stubs (no ptrace, no talloc
# needed) and drives it with a Python "app" that answers allow/deny. Run it from anywhere:  sh tests/firewall/run.sh
set -e
cd "$(dirname "$0")"
gcc -Wall -Wextra -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -I../../src -I. -o harness harness.c ../../src/extension/firewall/firewall.c
python3 test.py
python3 test_client.py
rm -f harness
