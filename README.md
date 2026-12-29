# rpmgraft

Inspect, graft and diff RPM packages, in a few hundred lines of pure-stdlib Python.

`rpmgraft` adds a scriptlet (`%pre`, `%post`, `%preun`, `%postun`) to an existing
`.rpm` **without recompressing or touching the payload**, then rebuilds the
signature header's digests and drops the package signature. The fsverity
file-signature tags sign the untouched files, so they are kept. It exists to show, in a
reproducible way, how little a repackaged RPM differs from the vendor's original,
and why that difference always includes a broken or missing signature.

It is the companion tool to the write-up *A repackaged RPM is almost the same file*
on <https://firekwinox.xyz>.

> **Authorized use only.** This is a research and detection-engineering tool.
> Use it on packages you build or are permitted to test. Repackaging someone
> else's signed software and shipping it to machines you do not own is, in most
> places, a crime. The examples here use a one-line benign marker as the payload.

## Install

```bash
pipx install .        # or: pip install .
# no dependencies; Python 3.9+
```

Or run it straight from the checkout: `python3 -m rpmgraft ...`

## Use

```bash
# 1. Look at a package: signature, immutable region, scriptlets, payload
rpmgraft inspect duf-0.8.1.rpm

# 2. Graft a post-install scriptlet, keeping the payload byte-for-byte
rpmgraft graft duf-0.8.1.rpm -o duf-grafted.rpm \
    --hook post --script 'echo touched >> /var/log/marker'

# 3. Compare the two, header tag by header tag
rpmgraft diff duf-0.8.1.rpm duf-grafted.rpm
```

`diff` on a grafted package prints the whole story:

```
+ POSTIN         'echo touched >> /var/log/marker'
+ POSTINPROG     '/bin/sh'
~ sig SHA256HEADER   67bc5d64699c426982... -> 885f7301a1db3af09e...
~ sig SIGSIZE        916611 -> 916683
payload: IDENTICAL (778f2683e457e027 / 778f2683e457e027)
4 header field(s) differ, payload bit-identical
```

## How it works

An RPM is `lead | signature header | main header | payload`. Scriptlets are
string tags in the **main header**, inside a self-describing *immutable region*.
`rpmgraft`:

1. adds the scriptlet tags to the region, in tag-sorted order, and rebuilds the
   region trailer, leaving the payload untouched;
2. recomputes the header digests in the signature header (SHA-256, SHA3-256,
   SHA-1 and the header+payload MD5/size, whichever the package used) and drops
   the tags that sign the header (RSA/DSA/PGP/GPG, the v6 OpenPGP tag).

It handles both rpm v4 and v6 packages. v6 adds a SHA3-256 header digest and
requires the index sorted by tag with the data store in that order, so the
region is rebuilt rather than spliced.

What it cannot do is forge the vendor's signature: that covers the header it just
changed. A grafted package installs fine wherever signatures are not enforced
(`rpm -i`, `dnf` on a local file, `%_pkgverify_level digest`), and is rejected
where they are (`%_pkgverify_level all`, a repo with `gpgcheck=1`). To make it
pass enforcement an attacker must get their own key trusted and re-sign, which
replaces the vendor identity with theirs. Both halves are the point.

## Detecting grafted packages

- Enforce signatures: `gpgcheck=1` on every repo, and `%_pkgverify_level all`.
- `rpm -K` returns 0 for an unsigned-but-intact package. Read `rpm -Kv` and
  require the `Signature ... OK` line, or check the key id matches the vendor.
- Compare scriptlets and header digests against a known-good copy;
  `rpm -qp --scripts` and `rpm -Va` are enough to start.

## Limitations

- Grafts into a hook the package does not already use; it refuses to overwrite
  an existing scriptlet (pick another hook).
- Assumes every tag sits inside the immutable region, which is true for packages
  built by `rpmbuild`, `nfpm` and `fpm`.
- Tested against rpm 4.16 (Rocky 9), 4.20 (Fedora 41) and 6.1 (Fedora rawhide).

## Tests

```bash
python3 tests/test_roundtrip.py      # self-contained, no rpm binary needed
```
