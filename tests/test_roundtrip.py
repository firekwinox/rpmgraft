"""Self-contained tests: build a synthetic RPM in memory, then exercise the tool.

No external rpm binary and no package fixture are needed. The synthetic package
is only as valid as rpmgraft's own parser requires, which is enough to test
parsing, grafting, payload preservation and the diff logic.
"""
import hashlib
import os
import struct
import sys

# allow running as `python3 tests/test_roundtrip.py` straight from the checkout
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rpmgraft.format import (
    HEADERIMMUTABLE, HEADERSIGNATURES, INT32, MAGIC, STRING, Entry, Rpm, RpmError,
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


def test_malformed_input_raises_rpmerror():
    """Corrupt packages must fail with RpmError, never a bare traceback."""
    raw = make_rpm()
    main_off = raw.find(MAGIC, 97)  # the first magic, at 96, is the signature header

    def expect_rpmerror(blob):
        try:
            Rpm(blob)
        except RpmError:
            return
        except Exception as exc:
            raise AssertionError(f"{type(exc).__name__} escaped instead of RpmError: {exc}")
        raise AssertionError("malformed package was accepted")

    expect_rpmerror(raw[:120])  # truncated file
    m = bytearray(raw)  # main header with no entries
    m[main_off + 8:main_off + 12] = struct.pack(">I", 0)
    expect_rpmerror(bytes(m))
    m = bytearray(raw)  # unknown entry type
    m[main_off + 20:main_off + 24] = struct.pack(">I", 99)
    expect_rpmerror(bytes(m))
    m = bytearray(raw)  # string offset past the end of the file
    m[main_off + 40:main_off + 44] = struct.pack(">I", 0xFFFFFFF0)
    expect_rpmerror(bytes(m))
    m = bytearray(raw)  # entry data past the end of the data store
    m[main_off + 24:main_off + 28] = struct.pack(">I", 0x1000)
    expect_rpmerror(bytes(m))


def test_graft_refuses_to_overwrite_input():
    import contextlib
    import io
    import tempfile
    from argparse import Namespace

    from rpmgraft.cli import cmd_graft

    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "pkg.rpm")
        with open(p, "wb") as fh:
            fh.write(make_rpm())
        with open(p, "rb") as fh:
            before = fh.read()
        with contextlib.redirect_stderr(io.StringIO()):
            rc = cmd_graft(Namespace(rpm=p, out=p, hook="post", script="echo hi",
                                     script_file=None, interpreter="/bin/sh",
                                     overwrite=False, append=False))
        assert rc != 0, "graft accepted an output path identical to the input"
        with open(p, "rb") as fh:
            assert fh.read() == before, "input package was modified"


def test_graft_overwrite_and_append_modes():
    rpm = Rpm(make_rpm())
    rpm.graft_scriptlet("post", "echo one")
    try:
        rpm.graft_scriptlet("post", "echo x")
        raise AssertionError("default mode should refuse an existing hook")
    except RpmError:
        pass
    final = rpm.graft_scriptlet("post", "echo two", mode="overwrite")
    assert final == "echo two"
    assert Rpm(rpm.to_bytes()).main_tag(1024).data == b"echo two\x00"
    final = rpm.graft_scriptlet("post", "echo three", mode="append")
    assert final == "echo two\necho three"
    out = Rpm(rpm.to_bytes())
    assert out.main_tag(1024).data == b"echo two\necho three\x00"
    assert sum(1 for e in out.main if e.tag == 1024) == 1  # still a single POSTIN tag


def test_graft_keeps_existing_interpreter():
    rpm = Rpm(make_rpm())
    rpm.graft_scriptlet("post", "echo one", "/bin/bash")
    rpm.graft_scriptlet("post", "echo two", mode="overwrite")  # no interpreter passed
    assert Rpm(rpm.to_bytes()).main_tag(1086).data == b"/bin/bash\x00"  # kept
    rpm.graft_scriptlet("post", "echo three", "/bin/zsh", mode="append")  # explicit override
    out = Rpm(rpm.to_bytes())
    assert out.main_tag(1086).data == b"/bin/zsh\x00"
    assert out.main_tag(1024).data == b"echo two\necho three\x00"


def test_graft_cli_prints_final_payload():
    import contextlib
    import io
    import tempfile
    from argparse import Namespace

    from rpmgraft.cli import cmd_graft

    with tempfile.TemporaryDirectory() as d:
        src, mid, dst = (os.path.join(d, n) for n in ("a.rpm", "b.rpm", "c.rpm"))
        with open(src, "wb") as fh:
            fh.write(make_rpm())
        ns = dict(rpm=src, out=mid, hook="post", script="echo one", script_file=None,
                  interpreter=None, overwrite=False, append=False)
        with contextlib.redirect_stdout(io.StringIO()):
            assert cmd_graft(Namespace(**ns)) == 0
        ns.update(rpm=mid, out=dst, script="echo two", append=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert cmd_graft(Namespace(**ns)) == 0
        assert "    echo one\n    echo two\n" in buf.getvalue()  # final payload as stored
        with open(dst, "rb") as fh:
            assert Rpm(fh.read()).main_tag(1024).data == b"echo one\necho two\x00"


def test_graft_flags_are_mutually_exclusive():
    import contextlib
    import io

    from rpmgraft.cli import main

    with contextlib.redirect_stderr(io.StringIO()):
        try:
            main(["graft", "a.rpm", "-o", "b.rpm", "--script", "x", "--overwrite", "--append"])
            raise AssertionError("--overwrite and --append should be mutually exclusive")
        except SystemExit as exc:
            assert exc.code == 2


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print(f"ok  {name}")
    print("all tests passed")
