#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
bash -n check.sh
npx cf workers types
npx biome check .
npx tsc -b
npx tsc --noEmit -p tsconfig.shared.json
npx tsc --noEmit -p tsconfig.worker.json
npx tsc --noEmit -p tsconfig.web.json
npx tsc --noEmit -p tsconfig.config.json
npx cf build
npx vitest run
