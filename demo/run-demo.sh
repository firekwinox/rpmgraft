#!/usr/bin/env bash
# Reproduce the article's experiments. Needs an RPM-based system (or container)
# with: rpm, curl, and rpmgraft on PATH (or run from the repo root).
#
#   docker run --rm -it -v "$PWD":/rpmgraft -w /rpmgraft fedora:41 bash
#   dnf -y install python3 rpm-sign curl && demo/run-demo.sh
set -euo pipefail

RG() { python3 -m rpmgraft "$@"; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "== fetch a real, unsigned package (duf, built by nfpm) =="
curl -fsSL -o "$work/duf.rpm" \
  https://github.com/muesli/duf/releases/download/v0.8.1/duf_0.8.1_linux_amd64.rpm
rpm -K "$work/duf.rpm" || true   # 'digests OK', exit 0, yet nothing is signed

echo; echo "== inspect =="
RG inspect "$work/duf.rpm"

echo; echo "== graft a benign marker and compare =="
RG graft "$work/duf.rpm" -o "$work/duf.grafted.rpm" \
   --hook post --script 'echo "rpmgraft demo $(id -un)" >> /var/log/rpmgraft-demo.log || true'
RG diff "$work/duf.rpm" "$work/duf.grafted.rpm"

echo; echo "== rpm accepts it; the scriptlet is there =="
rpm -Kv "$work/duf.grafted.rpm"
rpm -qp --scripts "$work/duf.grafted.rpm"

echo; echo "== enforcement: rejected only when signatures are required =="
rpm -K --define '_pkgverify_level all' "$work/duf.grafted.rpm" \
  && echo "accepted" || echo "rejected under _pkgverify_level all (expected)"

echo; echo "done."
