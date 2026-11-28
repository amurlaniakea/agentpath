#!/usr/bin/env bash
# Download the official SARIF 2.1.0 JSON schema so tests/test_sarif.py can validate the output.
set -euo pipefail
cd "$(dirname "$0")/.."
curl -fsSL -o tests/sarif-schema-2.1.0.json \
  https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json
echo "saved tests/sarif-schema-2.1.0.json"
