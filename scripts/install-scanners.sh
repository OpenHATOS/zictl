#!/usr/bin/env bash
# Linux x86-64 binaries. Hashes from the respective GitHub release assets.
set -euo pipefail
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo 'Requires Linux x86_64' >&2; exit 1; }
dest=${1:?Pass a destination directory}
mkdir -p "$dest"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

install_tool() {
    local repo=$1 asset=$2 digest=$3 member=$4
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 \
        "https://github.com/$repo/releases/download/$asset" -o "$tmp/archive"
    echo "$digest  $tmp/archive" | sha256sum -c -
    tar -xOzf "$tmp/archive" "$member" > "$tmp/tool"
    install -m 755 "$tmp/tool" "$dest/${member##*/}"
}

install_tool casey/just 1.60.0/just-1.60.0-x86_64-unknown-linux-musl.tar.gz \
    c8f0c3c43a4ad4061857a491dce23427f2828f24cff2ebb6dd8d8024ba79a131 just
install_tool trufflesecurity/trufflehog v3.100.2/trufflehog_3.100.2_linux_amd64.tar.gz \
    95768c11ecada399e88df145e9ea00fee3a83f473a63498892b492b168b06ee6 trufflehog
install_tool aquasecurity/trivy v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
    c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 trivy
install_tool gitleaks/gitleaks v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
    551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks
install_tool rustsec/rustsec cargo-audit/v0.22.2/cargo-audit-x86_64-unknown-linux-musl-v0.22.2.tgz \
    7fb9497f8594b389e5fce5ef9b92db08432996895b2e0c5a0167a69ed445c428 cargo-audit-x86_64-unknown-linux-musl-v0.22.2/cargo-audit
