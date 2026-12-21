set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Run all checks, even when a previous scanner found something.
scan:
    #!/usr/bin/env bash
    set -eu
    status=0
    for check in trufflehog gitleaks trivy audit; do
        echo "== $check =="
        just "$check" || status=1
    done
    exit "$status"

# Scan history without remote verification. Only print detector names and locations.
trufflehog:
    trufflehog git "file://$PWD" --no-update --no-verification --fail --fail-on-scan-errors --json | jq -c '{detector:.DetectorName, file:.SourceMetadata.Data.Git.file, line:.SourceMetadata.Data.Git.line, commit:.SourceMetadata.Data.Git.commit}'

# Check committed history and local files, including uncommitted work.
gitleaks:
    #!/usr/bin/env bash
    set -eu
    status=0
    gitleaks git --redact --no-banner --verbose --log-opts="--all HEAD" . || status=1
    gitleaks dir --redact --no-banner --verbose . || status=1
    exit "$status"

# Block high and critical dependency findings and misconfigurations.
trivy:
    trivy fs --no-progress --offline-scan --scanners vuln,misconfig --severity HIGH,CRITICAL --exit-code 1 --skip-dirs target --skip-dirs .git .

# Report all RustSec advisories and fail on new findings.
audit:
    bash scripts/audit.sh

# Also fail on existing findings, including maintenance warnings.
audit-strict:
    cargo audit --deny warnings
