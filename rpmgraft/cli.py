"""Command line: inspect, graft and diff RPM packages."""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

from . import format as fmt
from .format import BIN, INT16, INT32, INT64, I18N, STRING, STRING_ARRAY, Entry, Rpm, RpmError

# a small, human-friendly subset of main-header tag names
TAG_NAMES = {
    1000: "NAME", 1001: "VERSION", 1002: "RELEASE", 1004: "SUMMARY", 1006: "BUILDTIME",
    1007: "BUILDHOST", 1009: "SIZE", 1014: "LICENSE", 1015: "PACKAGER", 1016: "GROUP",
    1022: "ARCH", 1023: "PREIN", 1024: "POSTIN", 1025: "PREUN", 1026: "POSTUN",
    1037: "FILEFLAGS", 1044: "SOURCERPM", 1048: "REQUIREFLAGS", 1049: "REQUIRENAME",
    1050: "REQUIREVERSION", 1064: "RPMVERSION", 1085: "PREINPROG", 1086: "POSTINPROG",
    1087: "PREUNPROG", 1088: "POSTUNPROG", 1124: "PAYLOADFORMAT", 1125: "PAYLOADCOMPRESSOR",
    1126: "PAYLOADFLAGS", 1143: "FILEDEPENDSX", 1144: "FILEDEPENDSN", 1145: "DEPENDSDICT",
    5092: "PAYLOADDIGEST", 261: "COOKIE",
}
SIG_NAMES = {
    62: "HEADERSIGNATURES", 267: "DSAHEADER", 268: "RSAHEADER",
    269: "SHA1HEADER", 270: "LONGSIGSIZE", 273: "SHA256HEADER",
    274: "FILESIGNATURES", 275: "FILESIGNATURELENGTH", 278: "OPENPGP",
    279: "SHA3_256HEADER", 1000: "SIGSIZE", 1002: "SIGPGP", 1004: "SIGMD5",
    1005: "SIGGPG", 1007: "PAYLOADSIZE", 1008: "RESERVEDSPACE",
}
SIGNATURE_PRESENT = {268, 267, 1002, 1005, 278}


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


def _sig_name(tag: int) -> str:
    return str(SIG_NAMES.get(tag, tag))


def _brief(e: Entry, limit: int = 18) -> str:
    """Compact value for signature-header lines; digests are long hex strings."""
    if e.type == BIN:
        # binary blobs (digests, signatures, reserved padding): prefix + size,
        # so a padding-only change still shows
        return f"{e.data.hex()[:limit]}... ({len(e.data)} bytes)"
    v = str(_decode(e))
    return v if len(v) <= limit else v[:limit] + "..."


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
    if len(region.data) != 16:
        print("error: bad immutable-region trailer in main header", file=sys.stderr)
        return 1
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
    if os.path.realpath(args.out) == os.path.realpath(args.rpm):
        print("error: refusing to overwrite the input package; choose a different -o path",
              file=sys.stderr)
        return 2
    rpm = fmt.load(args.rpm)
    script = open(args.script_file).read() if args.script_file else args.script
    if script is None:
        print("error: pass --script or --script-file", file=sys.stderr)
        return 2
    mode = "overwrite" if args.overwrite else "append" if args.append else "refuse"
    try:
        rpm.graft_scriptlet(args.hook, script, args.interpreter, mode)
    except RpmError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    with open(args.out, "wb") as fh:
        fh.write(rpm.to_bytes())
    print(f"grafted %{args.hook} into {args.out}")
    print(f"  payload untouched: sha256 {_payload_sha(rpm)[:16]} ({len(rpm.payload)} bytes)")
    print(f"  signature: dropped (package is now unsigned; re-sign with rpmsign if you own a key)")
    # print the scriptlet back from the written file, so the final payload can
    # be verified exactly as stored rather than trusted from memory
    check = fmt.load(args.out)
    text_tag, prog_tag = fmt.SCRIPTLETS[args.hook]
    final = check.main_tag(text_tag)
    if final is None:
        print("error: output package lost the scriptlet; not claiming success", file=sys.stderr)
        return 1
    prog = check.main_tag(prog_tag)
    print(f"  final %{args.hook} scriptlet (interpreter: "
          f"{_decode(prog) if prog else '/bin/sh (rpm default)'}), exactly as stored:")
    for line in _decode(final).split("\n"):
        print(f"    {line}")
    return 0


def cmd_diff(args) -> int:
    a, b = fmt.load(args.a), fmt.load(args.b)
    ta = {e.tag: e for e in a.main[1:]}
    tb = {e.tag: e for e in b.main[1:]}
    sa = {e.tag: e for e in a.sig[1:]}
    sb = {e.tag: e for e in b.sig[1:]}
    n = 0
    for t in sorted(set(ta) - set(tb)):
        print(f"- {_name(t):<14} {_decode(ta[t])!r}")
        n += 1
    for t in sorted(set(tb) - set(ta)):
        print(f"+ {_name(t):<14} {_decode(tb[t])!r}")
        n += 1
    for t in sorted(set(ta) & set(tb)):
        if ta[t].data != tb[t].data:
            print(f"~ {_name(t):<14} {_decode(ta[t])!r} -> {_decode(tb[t])!r}")
            n += 1
    # the signature header moves too: digests are recomputed, signatures dropped
    for t in sorted(set(sa) - set(sb)):
        print(f"- sig {_sig_name(t):<14} ({len(sa[t].data)} bytes)")
        n += 1
    for t in sorted(set(sb) - set(sa)):
        print(f"+ sig {_sig_name(t):<14} {_brief(sb[t])}")
        n += 1
    for t in sorted(set(sa) & set(sb)):
        if sa[t].data != sb[t].data:
            print(f"~ sig {_sig_name(t):<14} {_brief(sa[t])} -> {_brief(sb[t])}")
            n += 1
    same = a.payload == b.payload
    print(f"payload: {'IDENTICAL' if same else 'DIFFERENT'} "
          f"({_payload_sha(a)[:16]} / {_payload_sha(b)[:16]})")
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
    g.add_argument("--interpreter", default=None,
                   help="scriptlet interpreter (default: keep the existing one, else /bin/sh)")
    mx = g.add_mutually_exclusive_group()
    mx.add_argument("--overwrite", action="store_true",
                    help="replace the scriptlet if this hook already has one")
    mx.add_argument("--append", action="store_true",
                    help="append to the existing scriptlet, separated by one newline")
    g.set_defaults(func=cmd_graft)

    d = sub.add_parser("diff", help="compare two packages, main and signature header tag by tag")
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
