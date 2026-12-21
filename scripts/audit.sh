#!/usr/bin/env bash
set -euo pipefail
report=$(mktemp)
trap 'rm -f "$report"' EXIT
status=0
cargo audit --json > "$report" || status=$?
# A vulnerability exits 1. Require a valid report and propagate operational errors.
if (( status != 0 )); then
    if (( status != 1 )) || ! jq -e '.vulnerabilities.found == true' "$report" >/dev/null; then
        exit "$status"
    fi
fi
test -s "$report"
jq -e '
    def findings: [.vulnerabilities.list[], (.warnings | .[] | .[])];
    def known:
        [.advisory.id, .package.name, .package.version] as $key |
        ($key == ["RUSTSEC-2023-0071","rsa","0.9.10"] or
         $key == ["RUSTSEC-2026-0543","chrono","0.4.46"]);
    findings as $all |
    ($all[] | {status: (if known then "existing" else "new" end),
        id: .advisory.id, title: .advisory.title, crate: .package.name, version: .package.version}),
    all($all[]; known)
' "$report"
