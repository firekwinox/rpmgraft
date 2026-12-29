# rpmgraft

Inspect, graft and diff RPM packages, in pure-stdlib Python.

`rpmgraft` adds a scriptlet (`%pre`, `%post`, `%preun`, `%postun`) to an existing `.rpm` **without recompressing or touching the payload.** The diff with the original package is *minimal*: a scriptlet is inserted, digests are recomputed and signatures dropped. Build time, build host, and most human-readable information stays untouched.

It is the companion tool to the write-up [Malicious RPM repackaging: who really verifies the signature?](https://firekwinox.xyz/articles/rpm-repackaging).

## Install

```bash
pipx install .
# or
pip install .

# or run it straight from the checkout
python3 -m rpmgraft --help
```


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

### When the hook already has a scriptlet

The default is to refuse: exit status 1, nothing written.
- `--append` extends the existing script (joined with a single **newline**)
- `--overwrite` replaces it

## How it works

An RPM is `lead | signature header | main header | payload`. Scriptlets are
string tags in the **main header**, inside a self-describing *immutable region*. `rpmgraft`:

1. adds the scriptlet tags to the region, in tag-sorted order, and rebuilds the
   region trailer, leaving the files payload untouched.
2. recomputes the header digests in the signature header (SHA-256, SHA3-256,
   SHA-1 and the header+payload MD5/size, whichever the package used) and drops
   the tags that sign the header (RSA/DSA/PGP/GPG, the v6 OpenPGP tag).

**It handles both rpm v4 and v6 packages.** v6 adds a SHA3-256 header digest and
requires the index sorted by tag with the data store in that order, so the
region is rebuilt rather than spliced.

## Tests

```bash
python3 tests/test_roundtrip.py
```