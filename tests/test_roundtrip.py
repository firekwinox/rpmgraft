"""Self-contained tests: build a synthetic RPM in memory, then exercise the tool.

No external rpm binary and no package fixture are needed. The synthetic package
is only as valid as rpmgraft's own parser requires, which is enough to test
parsing, grafting, payload preservation and the diff logic.
"""
import hashlib
import struct

from rpmgraft.format import (
    HEADERIMMUTABLE, HEADERSIGNATURES, INT32, STRING, Entry, Rpm, RpmError,
    SIG_SHA256, SIG_SIZE, _emit_header,
)


def make_rpm(payload=b"PAYLOAD-BYTES", name=b"demo"):
    main = _emit_header(HEADERIMMUTABLE, [Entry(1000, STRING, name + b"\x00", 1)])
    hpl = main + payload
    sig = _emit_header(HEADERSIGNATURES, [
        Entry(SIG_SHA256, STRING, hashlib.sha256(main).hexdigest().encode() + b"\x00", 1),
        Entry(SIG_SIZE, INT32, struct.pack(">I", len(hpl)), 1),
    ])
    lead = bytes([0xED, 0xAB, 0xEE, 0xDB]) + bytes(92)
    pad = b"\x00" * ((-len(sig)) % 8)
    return lead + sig + pad + main + payload


def test_parse_roundtrip_preserves_bytes():
    raw = make_rpm()
    rpm = Rpm(raw)
    again = Rpm(rpm.to_bytes())
    assert again.main_raw == rpm.main_raw
    assert again.payload == rpm.payload


def test_graft_adds_scriptlet_and_keeps_payload():
    rpm = Rpm(make_rpm(payload=b"DO-NOT-TOUCH"))
    before = rpm.payload
    rpm.graft_scriptlet("post", "echo hi", "/bin/sh")
    out = Rpm(rpm.to_bytes())
    post = out.main_tag(1024)
    prog = out.main_tag(1086)
    assert post is not None and post.data == b"echo hi\x00"
    assert prog is not None and prog.data == b"/bin/sh\x00"
    assert out.payload == before  # payload never changes


def test_graft_refuses_duplicate_hook():
    rpm = Rpm(make_rpm())
    rpm.graft_scriptlet("post", "echo one")
    try:
        rpm.graft_scriptlet("post", "echo two")
    except RpmError:
        return
    raise AssertionError("grafting the same hook twice should fail")


def test_graft_keeps_index_sorted():
    # rpm v6 requires the header index sorted by tag; graft must preserve that
    rpm = Rpm(make_rpm())
    rpm.graft_scriptlet("post", "echo p")
    rpm.graft_scriptlet("pre", "echo q")
    tags = [e.tag for e in rpm.main[1:]]  # skip the region entry
    assert tags == sorted(tags), tags
    assert 1023 in tags and 1024 in tags  # PREIN and POSTIN both present


def test_region_trailer_is_consistent_after_graft():
    rpm = Rpm(make_rpm())
    rpm.graft_scriptlet("pre", "echo x")
    nindex, _ = struct.unpack(">II", rpm.main_raw[8:16])
    data = 16 + nindex * 16
    _, _, roff, _ = struct.unpack(">IIII", rpm.main_raw[16:32])
    _, _, negoff, _ = struct.unpack(">iiii", rpm.main_raw[data + roff:data + roff + 16])
    assert -negoff // 16 == nindex  # every tag still inside the immutable region


def test_diff_covers_both_headers():
    import contextlib
    import io
    import os
    import tempfile
    from argparse import Namespace

    from rpmgraft.cli import cmd_diff

    raw = make_rpm()
    grafted = Rpm(raw)
    grafted.graft_scriptlet("post", "echo hi")
    with tempfile.TemporaryDirectory() as d:
        pa = os.path.join(d, "a.rpm")
        pb = os.path.join(d, "b.rpm")
        with open(pa, "wb") as fh:
            fh.write(raw)
        with open(pb, "wb") as fh:
            fh.write(grafted.to_bytes())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cmd_diff(Namespace(a=pa, b=pb))
    text = out.getvalue()
    assert "+ POSTIN" in text and "+ POSTINPROG" in text
    assert "~ sig SHA256HEADER" in text  # digest recomputed over the new header
    assert "~ sig SIGSIZE" in text       # header grew, so the size tag moves
    assert "4 header field(s) differ" in text


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")
    print("all tests passed")
