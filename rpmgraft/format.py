"""Pure-stdlib reader, writer and scriptlet-grafter for the RPM v3/v4 package format.

An RPM file is four parts laid out back to back:

    [ lead (96 bytes) ][ signature header ][ main header ][ payload ]

Both headers share one binary structure:

    magic(3) ver(1) reserved(4) nindex(4, BE) hsize(4, BE)
    nindex * index-entry(16 bytes: tag(4) type(4) offset(4) count(4), BE)
    hsize bytes of data store

Entry data lives in the data store at `offset`, laid out in index order.
The first entry is a *region* (tag 62 for the signature header, 63 for the
main header). Its data is a 16-byte trailer whose signed offset is -16*ril,
where ril is the number of entries inside the region. In a package built
normally every entry is inside the region, so ril == nindex.

The signature header carries digests and signatures computed over the main
header and the payload. Change one header byte and those digests no longer
match. This tool grafts a scriptlet into the main header while leaving the
payload untouched, then rebuilds the signature header's digests and drops
any signature. The vendor signature cannot survive, which is the point.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

MAGIC = bytes([0x8E, 0xAD, 0xE8, 0x01])
LEAD_MAGIC = bytes([0xED, 0xAB, 0xEE, 0xDB])
LEAD_LEN = 96

NULL, CHAR, INT8, INT16, INT32, INT64, STRING, BIN, STRING_ARRAY, I18N = range(10)
_FIXED = {NULL: 0, CHAR: 1, INT8: 1, INT16: 2, INT32: 4, INT64: 8}
_ALIGN = {INT16: 2, INT32: 4, INT64: 8}
TYPE_NAME = {
    NULL: "null", CHAR: "char", INT8: "int8", INT16: "int16", INT32: "int32",
    INT64: "int64", STRING: "string", BIN: "bin", STRING_ARRAY: "string[]", I18N: "i18n",
}

HEADERSIGNATURES = 62
HEADERIMMUTABLE = 63

# main-header scriptlet tags: hook -> (text tag, interpreter tag)
SCRIPTLETS = {
    "pre":    (1023, 1085),
    "post":   (1024, 1086),
    "preun":  (1025, 1087),
    "postun": (1026, 1088),
}

SIG_SHA1, SIG_SHA256, SIG_SHA3_256, SIG_MD5 = 269, 273, 279, 1004
SIG_SIZE, SIG_LONGSIZE = 1000, 270
# tags that sign the header; dropped when we repackage, since the header changes.
# v4: RSA/DSA/PGP/GPG. v6: the OpenPGP signature (278).
# The fsverity file-signature tags (274/275) sign file content only, which the
# graft never touches, so they are kept.
SIG_SIGNATURE_TAGS = {267, 268, 1002, 1005, 278}


class RpmError(Exception):
    pass


@dataclass
class Entry:
    tag: int
    type: int
    data: bytes   # this entry's own bytes in the data store
    count: int


def _pad(n: int, typ: int) -> int:
    return (-n) % _ALIGN.get(typ, 1)


def _entry_size(buf: bytes, start: int, typ: int, count: int) -> int:
    if typ in (STRING, STRING_ARRAY, I18N):
        p = start
        for _ in range(count if typ != STRING else 1):
            p = buf.index(0, p) + 1
        return p - start
    if typ == BIN:
        return count
    return _FIXED[typ] * count


def _parse_header(buf: bytes, off: int) -> tuple[list[Entry], int, int]:
    """Return (entries, data_start, end). entries[0] is the region."""
    if buf[off:off + 4] != MAGIC:
        raise RpmError(f"bad header magic at offset {off}")
    if off + 16 > len(buf):
        raise RpmError(f"truncated header at offset {off}")
    nindex, hsize = struct.unpack(">II", buf[off + 8:off + 16])
    if nindex == 0:
        raise RpmError(f"header at offset {off} has no entries (missing region trailer)")
    idx = off + 16
    data = idx + nindex * 16
    if data + hsize > len(buf):
        raise RpmError(f"header at offset {off} overruns the end of the file")
    entries = []
    for k in range(nindex):
        tag, typ, o, c = struct.unpack(">IIII", buf[idx + k * 16:idx + (k + 1) * 16])
        if typ > I18N:
            raise RpmError(f"entry tag {tag} in header at offset {off} has unknown type {typ}")
        if typ in (STRING, STRING_ARRAY, I18N) and c > hsize:
            # every string takes at least one byte, so count cannot exceed the store
            raise RpmError(f"entry tag {tag} in header at offset {off} has impossible count {c}")
        try:
            size = _entry_size(buf, data + o, typ, c)
        except ValueError:
            raise RpmError(f"entry tag {tag} in header at offset {off} has an unterminated string")
        if o + size > hsize:
            raise RpmError(f"entry tag {tag} in header at offset {off} overruns the data store")
        entries.append(Entry(tag, typ, buf[data + o:data + o + size], c))
    return entries, data, data + hsize


def _emit_header(region_tag: int, members: list[Entry]) -> bytes:
    """Serialise a header whose region holds exactly `members` (region excluded)."""
    data = bytearray()
    index_rest = bytearray()
    for e in members:
        data += b"\x00" * _pad(len(data), e.type)
        index_rest += struct.pack(">IIII", e.tag, e.type, len(data), e.count)
        data += e.data
    trailer_off = len(data)
    nindex = len(members) + 1
    data += struct.pack(">iiii", region_tag, BIN, -16 * nindex, 16)
    index = struct.pack(">IIII", region_tag, BIN, trailer_off, 16) + bytes(index_rest)
    return MAGIC + b"\x00\x00\x00\x00" + struct.pack(">II", nindex, len(data)) + bytes(index) + bytes(data)


class Rpm:
    def __init__(self, raw: bytes):
        if raw[:4] != LEAD_MAGIC:
            raise RpmError("not an RPM: bad lead magic")
        self.lead = raw[:LEAD_LEN]
        self.sig, _, sig_end = _parse_header(raw, LEAD_LEN)
        main_off = (sig_end + 7) & ~7
        self.main, _, main_end = _parse_header(raw, main_off)
        self.main_raw = raw[main_off:main_end]
        self.payload = raw[main_end:]

    def main_tag(self, tag: int) -> Entry | None:
        return next((e for e in self.main if e.tag == tag), None)

    def to_bytes(self) -> bytes:
        sig = _emit_header(HEADERSIGNATURES, self.sig[1:])
        pad = b"\x00" * ((-len(sig)) % 8)
        return self.lead + sig + pad + self.main_raw + self.payload

    def graft_scriptlet(self, hook: str, script: str, interpreter: str | None = None,
                        mode: str = "refuse") -> str:
        """Graft a scriptlet into the main header, in place, payload untouched.

        mode "refuse" (default) fails when the hook already has a scriptlet,
        "overwrite" replaces the existing script, "append" adds the new script
        after it, separated by a single newline. An existing interpreter tag is
        kept unless `interpreter` is passed explicitly. Returns the final script
        text exactly as stored in the header.
        """
        if hook not in SCRIPTLETS:
            raise RpmError(f"unknown hook {hook!r}; choose from {', '.join(SCRIPTLETS)}")
        if mode not in ("refuse", "overwrite", "append"):
            raise RpmError(f"unknown mode {mode!r}; choose from refuse, overwrite, append")
        if "\x00" in script:
            raise RpmError("script contains a NUL byte, which an rpm STRING cannot store")
        text_tag, prog_tag = SCRIPTLETS[hook]
        existing = self.main_tag(text_tag)
        if existing is None:
            prog = interpreter or "/bin/sh"
            self.main.append(Entry(text_tag, STRING, script.encode() + b"\x00", 1))
            self.main.append(Entry(prog_tag, STRING, prog.encode() + b"\x00", 1))
            final = script
        else:
            if mode == "refuse":
                raise RpmError(
                    f"package already has a %{hook} scriptlet; pick another hook "
                    "or choose overwrite/append mode so nothing is clobbered")
            old = existing.data.split(b"\x00", 1)[0].decode("utf-8", "replace")
            if mode == "overwrite":
                final = script
            else:
                old = old.rstrip("\n")
                final = old + "\n" + script if old else script
            existing.type, existing.count = STRING, 1
            existing.data = final.encode() + b"\x00"
            prog_entry = self.main_tag(prog_tag)
            if interpreter is not None:
                if prog_entry is None:
                    self.main.append(Entry(prog_tag, STRING, interpreter.encode() + b"\x00", 1))
                else:
                    prog_entry.data = interpreter.encode() + b"\x00"
        # rpm v6 requires the index sorted by tag and the data store in that
        # same order, so rebuild the whole region rather than splicing.
        members = sorted(self.main[1:], key=lambda e: e.tag)
        self.main_raw = _emit_header(HEADERIMMUTABLE, members)
        self.main, _, _ = _parse_header(self.main_raw, 0)
        self._reseal()
        return final

    def _reseal(self) -> None:
        """Recompute signature-header digests over the new main header, drop signatures."""
        hpl = self.main_raw + self.payload
        recomputed = {
            SIG_SHA1: (hashlib.sha1(self.main_raw, usedforsecurity=False).hexdigest().encode() + b"\x00", STRING, 1),
            SIG_SHA256: (hashlib.sha256(self.main_raw).hexdigest().encode() + b"\x00", STRING, 1),
            SIG_SHA3_256: (hashlib.sha3_256(self.main_raw).hexdigest().encode() + b"\x00", STRING, 1),
            SIG_MD5: (hashlib.md5(hpl, usedforsecurity=False).digest(), BIN, 16),
            SIG_SIZE: (struct.pack(">I", len(hpl) & 0xFFFFFFFF), INT32, 1),
            SIG_LONGSIZE: (struct.pack(">q", len(hpl)), INT64, 1),
        }
        rebuilt = [self.sig[0]]
        for e in self.sig[1:]:
            if e.tag in SIG_SIGNATURE_TAGS:
                continue  # drop signatures; keep digests and reserved padding
            if e.tag in recomputed:
                data, typ, cnt = recomputed[e.tag]
                e = Entry(e.tag, typ, data, cnt)
            rebuilt.append(e)
        self.sig = rebuilt


def load(path: str) -> Rpm:
    with open(path, "rb") as fh:
        return Rpm(fh.read())
