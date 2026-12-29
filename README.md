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

`inspect` prints:

```
lead: ok   signature header: 4 tags   main header: 43 tags
signature: NONE (digests only, nothing proves the origin)
  sig SHA256HEADER     67bc5d64699c4269824d16512d3938eb20784ca184b82cd3f9b8b35ac69e18fe
immutable region: 43 of 43 tags inside
scriptlets: none
payload: 915463 bytes, gzip compressed, sha256 778f2683e457e027
```

`graft` prints the final scriptlet read back from the written file, so what you
see is exactly what the package carries:

```
grafted %post into duf-grafted.rpm
  payload untouched: sha256 778f2683e457e027 (915463 bytes)
  signature: dropped (package is now unsigned; re-sign with rpmsign if you own a key)
  final %post scriptlet (interpreter: /bin/sh), exactly as stored:
    echo touched >> /var/log/marker
```

`diff` on a grafted package prints exact difference:

```
+ POSTIN         'echo touched >> /var/log/marker'
+ POSTINPROG     '/bin/sh'
~ sig SHA256HEADER   67bc5d64699c426982... -> 885f7301a1db3af09e...
~ sig SIGSIZE        916611 -> 916683
payload: IDENTICAL (778f2683e457e027 / 778f2683e457e027)
4 header field(s) differ, payload bit-identical
```

### When the hook already has a scriptlet

The default is to refuse: exit status 1, nothing written.

```bash
rpmgraft graft duf-grafted.rpm -o duf-grafted2.rpm --hook post \
    --script 'echo second marker >> /var/log/marker'
```

```
error: package already has a %post scriptlet; pick another hook or choose overwrite/append mode so nothing is clobbered
```

`--append` extends the existing script (joined with a single newline) and
`--overwrite` replaces it; the two flags are mutually exclusive. Both keep the
existing interpreter unless `--interpreter` is passed, and both print the final
payload read back from the written file:

```bash
rpmgraft graft duf-grafted.rpm -o duf-grafted2.rpm --hook post \
    --script 'echo second marker >> /var/log/marker' --append
```

```
grafted %post into duf-grafted2.rpm
  payload untouched: sha256 778f2683e457e027 (915463 bytes)
  signature: dropped (package is now unsigned; re-sign with rpmsign if you own a key)
  final %post scriptlet (interpreter: /bin/sh), exactly as stored:
    echo touched >> /var/log/marker
    echo second marker >> /var/log/marker
```

```bash
rpmgraft graft duf-grafted.rpm -o duf-grafted3.rpm --hook post \
    --script 'echo replaced >> /var/log/marker' --overwrite
```

```
grafted %post into duf-grafted3.rpm
  payload untouched: sha256 778f2683e457e027 (915463 bytes)
  signature: dropped (package is now unsigned; re-sign with rpmsign if you own a key)
  final %post scriptlet (interpreter: /bin/sh), exactly as stored:
    echo replaced >> /var/log/marker
```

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

## Limitations

- Assumes every tag sits inside the immutable region, which is true for packages
  built by `rpmbuild`, `nfpm` and `fpm`.
- Tested against rpm 4.16 (Rocky 9), 4.20 (Fedora 41) and 6.1 (Fedora rawhide).

## Tests

```bash
python3 tests/test_roundtrip.py
```