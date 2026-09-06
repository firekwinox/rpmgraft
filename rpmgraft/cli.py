"""Command line: inspect, graft and diff RPM packages."""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys

from . import format as fmt
from .format import BIN, INT16, INT32, INT64, I18N, STRING, STRING_ARRAY, Entry, Rpm, RpmError

# a small, human-friendly subset of main-header tag names
TAG_NAMES = {
    1000: "NAME", 1001: "VERSION", 1002: "RELEASE", 1004: "SUMMARY", 1006: "BUILDTIME",
    1007: "BUILDHOST", 1009: "SIZE", 1014: "LICENSE", 1015: "PACKAGER", 1016: "GROUP",
    1022: "ARCH", 1023: "PREIN", 1024: "POSTIN", 1025: "PREUN", 1026: "POSTUN",
    1044: "SOURCERPM", 1064: "RPMVERSION", 1085: "PREINPROG", 1086: "POSTINPROG",
    1087: "PREUNPROG", 1088: "POSTUNPROG", 1124: "PAYLOADFORMAT", 1125: "PAYLOADCOMPRESSOR",
    1126: "PAYLOADFLAGS", 5092: "PAYLOADDIGEST", 261: "COOKIE",
}
SIG_NAMES = {
    62: "HEADERSIGNATURES", 268: "RSA", 267: "DSA", 1002: "PGP", 1005: "GPG",
    269: "SHA1", 273: "SHA256", 1004: "MD5", 1000: "SIZE", 270: "LONGSIZE",
    1007: "PAYLOADSIZE", 1008: "RESERVEDSPACE", 274: "OPENPGP", 275: "SIG_TIME",
}
SIGNATURE_PRESENT = {268, 267, 1002, 1005}


def _decode(e: Entry):
    if e.type in (STRING, I18N):
        return e.data.split(b"\x00", 1)[0].decode("utf-8", "replace")
    if e.type == STRING_ARRAY:
        return [s.decode("utf-8", "replace") for s in e.data.split(b"\x00")[:-1]]
    if e.type in (INT16, INT32, INT64):
        w = {INT16: 2, INT32: 4, INT64: 8}[e.type]
        vals = [int.from_bytes(e.data[i:i + w], "big") for i in range(0, len(e.data), w)]
        return vals[0] if len(vals) == 1 else vals
    return e.data.hex()


def _name(tag: int) -> str:
    return TAG_NAMES.get(tag, str(tag))


def _payload_sha(rpm: Rpm) -> str:
    return hashlib.sha256(rpm.payload).hexdigest()


def cmd_inspect(args) -> int:
    rpm = fmt.load(args.rpm)
    print(f"lead: ok   signature header: {len(rpm.sig)} tags   main header: {len(rpm.main)} tags")
    sig_tags = {e.tag for e in rpm.sig}
    signed = sorted(SIG_NAMES[t] for t in sig_tags & SIGNATURE_PRESENT)
    print(f"signature: {', '.join(signed) if signed else 'NONE (digests only, nothing proves the origin)'}")
    for e in rpm.sig:
        if e.tag in (fmt.SIG_SHA256, fmt.SIG_MD5):
            print(f"  sig {SIG_NAMES.get(e.tag, e.tag):<16} {_decode(e)}")
    region = rpm.main[0]
    _, _, negoff, _ = struct.unpack(">iiii", region.data)
    inside = -negoff // 16
    print(f"immutable region: {inside} of {len(rpm.main)} tags inside"
          + ("" if inside == len(rpm.main) else "  <-- tags outside the region!"))
    scripts = [(h, t, p) for h, (t, p) in fmt.SCRIPTLETS.items() if rpm.main_tag(t)]
    if scripts:
        for hook, t, p in scripts:
            prog = rpm.main_tag(p)
            print(f"scriptlet %{hook} ({_decode(prog) if prog else '?'}):")
            print("    " + _decode(rpm.main_tag(t)).replace("\n", "\n    "))
    else:
        print("scriptlets: none")
    comp = rpm.main_tag(1125)
    print(f"payload: {len(rpm.payload)} bytes, {_decode(comp) if comp else '?'} compressed, "
          f"sha256 {_payload_sha(rpm)[:16]}")
    return 0


def cmd_graft(args) -> int:
    rpm = fmt.load(args.rpm)
    script = open(args.script_file).read() if args.script_file else args.script
    if script is None:
        print("error: pass --script or --script-file", file=sys.stderr)
        return 2
    try:
        rpm.graft_scriptlet(args.hook, script, args.interpreter)
    except RpmError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    with open(args.out, "wb") as fh:
        fh.write(rpm.to_bytes())
    print(f"grafted %{args.hook} into {args.out}")
    print(f"  payload untouched: sha256 {_payload_sha(rpm)[:16]} ({len(rpm.payload)} bytes)")
    print(f"  signature: dropped (package is now unsigned; re-sign with rpmsign if you own a key)")
    return 0


def cmd_diff(args) -> int:
    a, b = fmt.load(args.a), fmt.load(args.b)
    ta = {e.tag: e for e in a.main[1:]}
    tb = {e.tag: e for e in b.main[1:]}
    added = sorted(set(tb) - set(ta))
    removed = sorted(set(ta) - set(tb))
    changed = sorted(t for t in set(ta) & set(tb) if ta[t].data != tb[t].data)
    for t in removed:
        print(f"- {_name(t):<14} {_decode(ta[t])!r}")
    for t in added:
        print(f"+ {_name(t):<14} {_decode(tb[t])!r}")
    for t in changed:
        print(f"~ {_name(t):<14} {_decode(ta[t])!r} -> {_decode(tb[t])!r}")
    sig_a = sorted(SIG_NAMES.get(e.tag, e.tag) for e in a.sig if e.tag in SIGNATURE_PRESENT) or ["none"]
    sig_b = sorted(SIG_NAMES.get(e.tag, e.tag) for e in b.sig if e.tag in SIGNATURE_PRESENT) or ["none"]
    if sig_a != sig_b:
        print(f"~ signature     {sig_a} -> {sig_b}")
    same = a.payload == b.payload
    print(f"payload: {'IDENTICAL' if same else 'DIFFERENT'} "
          f"({_payload_sha(a)[:16]} / {_payload_sha(b)[:16]})")
    n = len(added) + len(removed) + len(changed)
    print(f"{n} header field(s) differ"
          + (", payload bit-identical" if same else ", payload changed"))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="rpmgraft", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    ins = sub.add_parser("inspect", help="show structure, signature, scriptlets, payload")
    ins.add_argument("rpm")
    ins.set_defaults(func=cmd_inspect)

    g = sub.add_parser("graft", help="add a scriptlet, keep the payload, drop the signature")
    g.add_argument("rpm")
    g.add_argument("-o", "--out", required=True, help="output package path")
    g.add_argument("--hook", default="post", choices=list(fmt.SCRIPTLETS),
                   help="scriptlet to add (default: post)")
    g.add_argument("--script", help="scriptlet body")
    g.add_argument("--script-file", help="read the scriptlet body from a file")
    g.add_argument("--interpreter", default="/bin/sh", help="interpreter (default: /bin/sh)")
    g.set_defaults(func=cmd_graft)

    d = sub.add_parser("diff", help="compare two packages, header tag by header tag")
    d.add_argument("a")
    d.add_argument("b")
    d.set_defaults(func=cmd_diff)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except RpmError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
