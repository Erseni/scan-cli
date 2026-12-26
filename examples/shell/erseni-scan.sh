#!/bin/sh
set -eu
: "${ERSENI_SCAN_TOKEN:?Set ERSENI_SCAN_TOKEN from the secret store of your CI}"
npx --yes @erseni/scan@0.1.3 ci --url https://example.com/ --baseline previous --on-missing-baseline warn --severity high
