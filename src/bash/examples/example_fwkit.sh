#!/usr/bin/env bash
# Example: source the fwkit Bash library and use its detection primitives.
set -euo pipefail
cd "$(dirname "$0")/.."
. lib/fwkit.sh

echo "entropy(aaaaaaaa) : $(fwkit_shannon_entropy 'aaaaaaaa')"
echo "entropy(a1b2c3d4) : $(fwkit_shannon_entropy 'a1b2c3d4e5f6')"
echo "fw verdict(1,0,5) : $(fwkit_firewall_verdict 1 0 5)"
echo "beacon 60s x6     : $(fwkit_beaconing 0.25 0 60 120 180 240 300)"
echo "beacon irregular  : $(fwkit_beaconing 0.25 0 3 120 121 400)"
