"""ELF header + program header parsing, just enough to answer two
questions: is this .so aligned for 16 KB pages, and was it linked
with the basic hardening flags (NX stack, RELRO, position
independent)? That lives in the program headers. The dynamic
section + dynamic symbol table get read too now (AH135-AH137:
text relocations, full vs partial RELRO, stack canary), plus
relocation tables, PT_GNU_PROPERTY and segment geometry
(AH184-AH187) — still headers/tables only, never code, and
only from a bounded prefix of the file the scanner streams.

Android 15+ devices can run 16 KB page size, and Play wants apps
targeting API 35+ to support it. For a 64-bit .so that means every
PT_LOAD segment needs p_align >= 16384. 32-bit libs are exempt
(16 KB devices are 64-bit only), so the scanner skips those, but
this parser still reads them fine — bitness comes from the ELF
header, not from which lib/<abi>/ folder the file sits in.

Stdlib only, and the input is untrusted: every offset/count from
the file is checked against the real file size before it's used,
and anything malformed raises ElfError instead of crashing or
trying to allocate gigabytes for a lying phdr table.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

PAGE_16K = 16384
PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_RELRO = 0x6474E552
PT_GNU_STACK = 0x6474E551
PT_GNU_PROPERTY = 0x6474E553
EM_386, EM_ARM, EM_X86_64, EM_AARCH64 = 3, 40, 62, 183
PF_X, PF_W, PF_R = 1, 2, 4
ET_REL, ET_EXEC, ET_DYN = 1, 2, 3

# A real .so has ~10 program headers. 1 MiB of phdr table is
# ~18k of them, already absurd; past that it's crafted, not built.
MAX_PHDR_TABLE_BYTES = 1024 * 1024

_EHDR_SIZE = {32: 52, 64: 64}
_PHDR_SIZE = {32: 32, 64: 56}


class ElfError(ValueError):
    """Not an ELF, or an ELF too broken to trust the headers of."""


@dataclass
class LoadSegment:
    offset: int
    vaddr: int
    align: int

    @property
    def page_16k_ok(self) -> bool:
        # p_align 0/1 means "no constraint", which is exactly the
        # problem: nothing promised the loader 16 KB alignment.
        # Non-power-of-two align is invalid ELF on its own. And
        # even with a big p_align, vaddr/offset congruence mod
        # 16 KB is what lets the loader mmap the segment in place;
        # a spec-conforming file gets this for free from p_align,
        # a crafted one might not.
        if self.align < PAGE_16K or self.align & (self.align - 1):
            return False
        return (self.vaddr - self.offset) % PAGE_16K == 0


@dataclass
class Segment:
    type: int
    flags: int                # PF_R/PF_W/PF_X bits
    offset: int
    vaddr: int
    align: int
    filesz: int = 0
    memsz: int = 0
    paddr: int = 0


@dataclass
class DynamicInfo:
    """What PT_DYNAMIC + .dynsym said, when they could be read.

    parsed=False means the dynamic segment wasn't in the bytes
    we were given (truncated prefix, no PT_DYNAMIC, malformed):
    callers must not claim "no BIND_NOW / no canary" from that.
    canary=None is the same honesty for the symbol table alone:
    dynamic tags parsed fine but .dynsym/.dynstr weren't
    reachable, so absence of __stack_chk_fail proves nothing.
    """
    parsed: bool = False
    bind_now: bool = False
    textrel: bool = False
    canary: bool | None = None
    fortify_imports: int | None = None
    # DT_NEEDED names and DT_RPATH/DT_RUNPATH strings, decoded
    # only when .dynstr was fully inside the read prefix —
    # empty means "none seen", which is not claimed as "none
    # there" when the string table wasn't reachable (AH148).
    needed: tuple[str, ...] = ()
    rpaths: tuple[str, ...] = ()
    # Unbounded libc imports (strcpy & friends) from a fully
    # read .dynsym; empty when the symbol table wasn't read.
    unsafe_imports: tuple[str, ...] = ()
    # DT_PLTGOT address (AH186: is the GOT inside RELRO when
    # BIND_NOW claims full RELRO?) and relocation targets that
    # land in an executable PT_LOAD (AH185). relocations_parsed
    # is False when a table sat past the read prefix; found
    # text relocations are still a positive claim then.
    pltgot: int | None = None
    text_relocations: tuple[int, ...] = ()
    relocations_parsed: bool = False


@dataclass
class ElfInfo:
    bits: int                 # 32 or 64, from EI_CLASS
    endian: str               # "little" or "big", from EI_DATA
    machine: int              # e_machine, raw
    loads: list[LoadSegment] = field(default_factory=list)
    elf_type: int = ET_DYN    # e_type: DYN = shared lib / PIE
    segments: list[Segment] = field(default_factory=list)
    dynamic: DynamicInfo = field(default_factory=DynamicInfo)
    entry: int = 0            # e_entry
    file_size: int = 0        # real entry size (AH187 geometry)
    # PT_GNU_PROPERTY feature bits (AH184): BTI/PAC on AArch64,
    # IBT/SHSTK on x86. present-but-unparsed must not read as
    # "not protected"; absent segment is not graded at all.
    gnu_property_present: bool = False
    gnu_property_parsed: bool = False
    gnu_features: int | None = None

    @property
    def gnu_stack_flags(self) -> int | None:
        """p_flags of PT_GNU_STACK, None when the segment is absent
        (nobody promised the loader a non-executable stack)."""
        for seg in self.segments:
            if seg.type == PT_GNU_STACK:
                return seg.flags
        return None

    @property
    def has_relro(self) -> bool:
        return any(s.type == PT_GNU_RELRO for s in self.segments)

    @property
    def wx_loads(self) -> int:
        """PT_LOAD segments that are writable AND executable."""
        return sum(1 for s in self.segments
                   if s.type == PT_LOAD
                   and s.flags & PF_W and s.flags & PF_X)


@dataclass
class _Ehdr:
    bits: int
    endian: str
    machine: int
    elf_type: int
    phoff: int
    phentsize: int
    phnum: int
    entry: int = 0
    file_size: int = 0

    @property
    def table_end(self) -> int:
        return self.phoff + self.phnum * self.phentsize


def read_ehdr(head: bytes, file_size: int) -> _Ehdr:
    """Parse the ELF header from the first bytes of the file.

    `head` is a prefix (the scanner streams only what's needed);
    `file_size` is the entry's real size, used to reject phdr
    tables that claim to live past EOF. Raises ElfError with a
    short reason the finding can quote.
    """
    if len(head) < 16 or head[:4] != b"\x7fELF":
        raise ElfError("no ELF magic")
    ei_class, ei_data = head[4], head[5]
    if ei_class not in (1, 2):
        raise ElfError(f"bad EI_CLASS {ei_class}")
    if ei_data not in (1, 2):
        raise ElfError(f"bad EI_DATA {ei_data}")
    bits = 32 if ei_class == 1 else 64
    endian = "little" if ei_data == 1 else "big"
    pre = "<" if ei_data == 1 else ">"
    if len(head) < _EHDR_SIZE[bits] or file_size < _EHDR_SIZE[bits]:
        raise ElfError("truncated ELF header")
    elf_type, machine = struct.unpack_from(pre + "HH", head, 16)
    if bits == 64:
        entry = struct.unpack_from(pre + "Q", head, 24)[0]
        phoff = struct.unpack_from(pre + "Q", head, 32)[0]
        phentsize, phnum = struct.unpack_from(pre + "HH", head, 54)
    else:
        entry = struct.unpack_from(pre + "I", head, 24)[0]
        phoff = struct.unpack_from(pre + "I", head, 28)[0]
        phentsize, phnum = struct.unpack_from(pre + "HH", head, 42)
    if phnum == 0xFFFF:
        # PN_XNUM: real count hides in section header 0. No real
        # .so has 65535 program headers; call it unreadable rather
        # than go parse section headers for a crafted file.
        raise ElfError("e_phnum is PN_XNUM (0xffff)")
    if phnum == 0 or phoff == 0:
        raise ElfError("no program headers")
    if phentsize < _PHDR_SIZE[bits]:
        raise ElfError(f"e_phentsize {phentsize} too small")
    ehdr = _Ehdr(bits, endian, machine, elf_type, phoff,
                 phentsize, phnum, entry, file_size)
    if ehdr.table_end > file_size:
        raise ElfError("program header table past end of file")
    if phnum * phentsize > MAX_PHDR_TABLE_BYTES:
        raise ElfError("program header table absurdly large")
    return ehdr


def read_segments(head: bytes, ehdr: _Ehdr) -> list[Segment]:
    """Every program header, from a prefix that covers the table.

    Caller guarantees len(head) >= ehdr.table_end (or the file
    lied while streaming, which shows up here as truncation).
    The 64-bit phdr puts p_flags second; the 32-bit one puts it
    near the end. Mixing those up reads p_offset as flags, which
    looks like every segment is W+X. Ask me how I know. (Tests.)
    """
    if len(head) < ehdr.table_end:
        raise ElfError("truncated program header table")
    pre = "<" if ehdr.endian == "little" else ">"
    segments = []
    for i in range(ehdr.phnum):
        off = ehdr.phoff + i * ehdr.phentsize
        p_type = struct.unpack_from(pre + "I", head, off)[0]
        if ehdr.bits == 64:
            p_flags = struct.unpack_from(pre + "I", head, off + 4)[0]
            p_offset, p_vaddr, p_paddr = struct.unpack_from(
                pre + "QQQ", head, off + 8)
            p_filesz, p_memsz = struct.unpack_from(
                pre + "QQ", head, off + 32)
            p_align = struct.unpack_from(pre + "Q", head, off + 48)[0]
        else:
            p_offset, p_vaddr, p_paddr = struct.unpack_from(
                pre + "III", head, off + 4)
            p_filesz, p_memsz = struct.unpack_from(
                pre + "II", head, off + 16)
            p_flags = struct.unpack_from(pre + "I", head, off + 24)[0]
            p_align = struct.unpack_from(pre + "I", head, off + 28)[0]
        segments.append(Segment(p_type, p_flags, p_offset,
                                p_vaddr, p_align, p_filesz,
                                p_memsz, p_paddr))
    return segments


def elf_info(ehdr: _Ehdr, segments: list[Segment],
             blob: bytes = b"") -> ElfInfo:
    loads = [LoadSegment(s.offset, s.vaddr, s.align)
             for s in segments if s.type == PT_LOAD]
    present, parsed, features = _gnu_property(
        blob, ehdr, segments) if blob else (False, False, None)
    return ElfInfo(ehdr.bits, ehdr.endian, ehdr.machine, loads,
                   elf_type=ehdr.elf_type, segments=segments,
                   dynamic=parse_dynamic(blob, ehdr, segments)
                   if blob else DynamicInfo(),
                   entry=ehdr.entry, file_size=ehdr.file_size,
                   gnu_property_present=present,
                   gnu_property_parsed=parsed,
                   gnu_features=features)


def _gnu_property(blob: bytes, ehdr: _Ehdr,
                  segments: list[Segment]):
    """(present, parsed, feature_bits) from PT_GNU_PROPERTY.

    The note carries NT_GNU_PROPERTY_TYPE_0 properties; the
    feature property type is processor-specific (AArch64
    FEATURE_1_AND 0xc0000000: BTI|PAC; x86 FEATURE_1_AND
    0xc0000002: IBT|SHSTK). A present segment whose note sits
    past the read prefix comes back parsed=False — "could not
    check", never "not protected" (AH184)."""
    segment = next((s for s in segments
                    if s.type == PT_GNU_PROPERTY), None)
    if segment is None:
        return False, False, None
    if not segment.filesz or segment.filesz > 1024 * 1024 \
            or segment.offset + segment.filesz > len(blob):
        return True, False, None
    pre = "<" if ehdr.endian == "little" else ">"
    feature_type = {EM_AARCH64: 0xC0000000,
                    EM_X86_64: 0xC0000002,
                    EM_386: 0xC0000002}.get(ehdr.machine)
    pos = segment.offset
    end = segment.offset + segment.filesz
    features: int | None = None
    while pos + 12 <= end:
        namesz, descsz, note_type = struct.unpack_from(
            pre + "III", blob, pos)
        name_at = pos + 12
        desc_at = name_at + ((namesz + 3) & ~3)
        next_at = desc_at + ((descsz + 3) & ~3)
        if namesz > 64 or desc_at > end or next_at > end:
            return True, False, None
        name = blob[name_at:name_at + namesz].rstrip(b"\x00")
        if name == b"GNU" and note_type == 5 \
                and feature_type is not None:
            at = desc_at
            pad = 8 if ehdr.bits == 64 else 4
            while at + 8 <= desc_at + descsz:
                pr_type, pr_datasz = struct.unpack_from(
                    pre + "II", blob, at)
                if at + 8 + pr_datasz > desc_at + descsz:
                    return True, False, None
                if pr_type == feature_type and pr_datasz >= 4:
                    features = struct.unpack_from(
                        pre + "I", blob, at + 8)[0]
                at += 8 + ((pr_datasz + pad - 1) & ~(pad - 1))
        pos = next_at
    # Segment read fine; no feature property = bits are 0.
    return True, True, features if features is not None else 0


def parse_elf(blob: bytes) -> ElfInfo:
    """Whole-file convenience wrapper (tests, small files)."""
    ehdr = read_ehdr(blob, len(blob))
    return elf_info(ehdr, read_segments(blob, ehdr), blob)


# ---- dynamic section + dynsym (AH135-AH137) -------------------------------
# DT_BIND_NOW / DF_BIND_NOW / DF_1_NOW is the difference between
# full RELRO (GOT read-only after relocation) and partial (the
# .got.plt stays writable for lazy binding). DT_TEXTREL means the
# loader has to patch text pages writable at load time. And
# __stack_chk_fail in .dynsym is the stack canary's import — its
# absence in a fully-read symbol table means no canary (or no
# function the compiler thought needed one; the finding says so).
_DT_NULL, _DT_NEEDED, _DT_HASH, _DT_STRTAB, _DT_SYMTAB = 0, 1, 4, 5, 6
_DT_STRSZ, _DT_SYMENT, _DT_RPATH, _DT_TEXTREL = 10, 11, 15, 22
_DT_RUNPATH = 29
_DT_BIND_NOW, _DT_FLAGS = 24, 30
_DT_PLTRELSZ, _DT_PLTGOT = 2, 3
_DT_RELA, _DT_RELASZ, _DT_RELAENT = 7, 8, 9
_DT_REL, _DT_RELSZ, _DT_RELENT = 17, 18, 19
_DT_PLTREL, _DT_JMPREL = 20, 23
_MAX_RELOCATIONS = 1_000_000
_DT_GNU_HASH = 0x6FFFFEF5
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_TEXTREL, _DF_BIND_NOW = 0x4, 0x8
_DF_1_NOW = 0x1
_MAX_DYNAMIC_ENTRIES = 4096
_MAX_DYNSYMS = 200_000


def _vaddr_to_offset(segments: list[Segment], vaddr: int) -> int | None:
    for seg in segments:
        if seg.type == PT_LOAD and seg.filesz \
                and seg.vaddr <= vaddr < seg.vaddr + seg.filesz:
            return seg.offset + (vaddr - seg.vaddr)
    return None


def _dynsym_count(blob: bytes, pre: str, bits: int,
                  tags: dict[int, int],
                  segments: list[Segment]) -> int | None:
    """Symbol count from DT_HASH nchain, or by walking DT_GNU_HASH
    buckets/chains. None when neither is readable — guessing a
    count from strtab distance is how parsers read past tables."""
    if _DT_HASH in tags:
        off = _vaddr_to_offset(segments, tags[_DT_HASH])
        if off is not None and off + 8 <= len(blob):
            nchain = struct.unpack_from(pre + "I", blob, off + 4)[0]
            return nchain if nchain <= _MAX_DYNSYMS else None
    if _DT_GNU_HASH in tags:
        off = _vaddr_to_offset(segments, tags[_DT_GNU_HASH])
        if off is None or off + 16 > len(blob):
            return None
        nbuckets, symoffset, bloom_size, _shift = struct.unpack_from(
            pre + "IIII", blob, off)
        word = 8 if bits == 64 else 4
        buckets_off = off + 16 + bloom_size * word
        chain_off = buckets_off + nbuckets * 4
        if nbuckets > _MAX_DYNSYMS or chain_off > len(blob):
            return None
        highest = 0
        for i in range(nbuckets):
            if buckets_off + 4 * i + 4 > len(blob):
                return None
            bucket = struct.unpack_from(
                pre + "I", blob, buckets_off + 4 * i)[0]
            if bucket < symoffset:
                continue
            idx = bucket
            while True:
                pos = chain_off + (idx - symoffset) * 4
                if pos + 4 > len(blob) or idx > _MAX_DYNSYMS:
                    return None
                value = struct.unpack_from(pre + "I", blob, pos)[0]
                idx += 1
                if value & 1:
                    break
            highest = max(highest, idx)
        return highest or None
    return None



def _text_relocations(blob: bytes, pre: str, bits: int,
                      tags: dict[int, int],
                      segments: list[Segment]):
    """(offsets, all_tables_read): relocation targets landing
    in an executable PT_LOAD (AH185).

    Normal relocations patch .data.rel.ro / .got — writable
    segments. One whose r_offset sits in the R+X load means
    the loader patches code/rodata pages writable at load
    time, DT_TEXTREL's quieter cousin. Tables: DT_RELA/DT_REL
    plus DT_JMPREL (whose entry flavour DT_PLTREL names),
    deduplicated by address since JMPREL usually points into
    the main table."""
    tables: list[tuple[int, int, int, bool]] = []
    if _DT_RELA in tags and tags.get(_DT_RELASZ):
        tables.append((tags[_DT_RELA], tags[_DT_RELASZ],
                       tags.get(_DT_RELAENT,
                                24 if bits == 64 else 12), True))
    if _DT_REL in tags and tags.get(_DT_RELSZ):
        tables.append((tags[_DT_REL], tags[_DT_RELSZ],
                       tags.get(_DT_RELENT,
                                16 if bits == 64 else 8), False))
    if _DT_JMPREL in tags and tags.get(_DT_PLTRELSZ):
        is_rela = tags.get(_DT_PLTREL) == _DT_RELA
        tables.append((tags[_DT_JMPREL], tags[_DT_PLTRELSZ],
                       24 if bits == 64 and is_rela else
                       16 if bits == 64 else
                       12 if is_rela else 8, is_rela))
    if not tables:
        return (), True
    exec_ranges = [(s.vaddr, s.vaddr + max(s.memsz, s.filesz))
                   for s in segments
                   if s.type == PT_LOAD and s.flags & PF_X]
    found: list[int] = []
    all_read = True
    seen_tables: set[tuple[int, int]] = set()
    budget = _MAX_RELOCATIONS
    for addr, size, ent, _is_rela in tables:
        if (addr, size) in seen_tables:
            continue
        seen_tables.add((addr, size))
        minimum = 16 if bits == 64 else 8
        if ent < minimum or ent > 256 or size % ent:
            all_read = False
            continue
        count = size // ent
        if count > budget:
            all_read = False
            continue
        budget -= count
        off = _vaddr_to_offset(segments, addr)
        if off is None or off + size > len(blob):
            all_read = False
            continue
        for i in range(count):
            if bits == 64:
                r_offset = struct.unpack_from(
                    pre + "Q", blob, off + i * ent)[0]
            else:
                r_offset = struct.unpack_from(
                    pre + "I", blob, off + i * ent)[0]
            if any(lo <= r_offset < hi
                   for lo, hi in exec_ranges):
                found.append(r_offset)
                if len(found) >= 64:
                    return tuple(found), all_read
    return tuple(found), all_read


def parse_dynamic(blob: bytes, ehdr: _Ehdr,
                  segments: list[Segment]) -> DynamicInfo:
    """Read PT_DYNAMIC (+ .dynsym names) from a file prefix.

    Never raises: anything malformed or past the end of the
    prefix comes back parsed=False / canary=None, because "could
    not check" must not read as "not hardened" (same rule as
    AH115)."""
    info = DynamicInfo()
    dynamic = next((s for s in segments if s.type == PT_DYNAMIC),
                   None)
    if dynamic is None or not dynamic.filesz:
        return info
    pre = "<" if ehdr.endian == "little" else ">"
    entry = 16 if ehdr.bits == 64 else 8
    count = dynamic.filesz // entry
    if count == 0 or count > _MAX_DYNAMIC_ENTRIES:
        return info
    if dynamic.offset + count * entry > len(blob):
        return info  # prefix didn't reach the whole segment
    tags: dict[int, int] = {}
    # DT_NEEDED repeats (one per library) and RPATH/RUNPATH are
    # string-table offsets, so the first-wins tags dict would
    # lose all but one — collect those separately (AH148).
    needed_offsets: list[int] = []
    rpath_offsets: list[int] = []
    for i in range(count):
        off = dynamic.offset + i * entry
        if ehdr.bits == 64:
            tag, value = struct.unpack_from(pre + "qQ", blob, off)
        else:
            tag, value = struct.unpack_from(pre + "iI", blob, off)
        if tag == _DT_NULL:
            break
        if tag == _DT_NEEDED and len(needed_offsets) < 512:
            needed_offsets.append(value)
        elif tag in (_DT_RPATH, _DT_RUNPATH) \
                and len(rpath_offsets) < 16:
            rpath_offsets.append(value)
        tags.setdefault(tag, value)
    info.parsed = True
    info.bind_now = (_DT_BIND_NOW in tags
                     or bool(tags.get(_DT_FLAGS, 0) & _DF_BIND_NOW)
                     or bool(tags.get(_DT_FLAGS_1, 0) & _DF_1_NOW))
    info.textrel = (_DT_TEXTREL in tags
                    or bool(tags.get(_DT_FLAGS, 0) & _DF_TEXTREL))
    if _DT_PLTGOT in tags:
        info.pltgot = tags[_DT_PLTGOT]
    info.text_relocations, info.relocations_parsed = \
        _text_relocations(blob, pre, ehdr.bits, tags, segments)

    # DT_NEEDED / RPATH strings need only .dynstr, not .dynsym.
    # Decode them only when the whole string table is inside the
    # prefix; a truncated table means not claimed, not "clean".
    if _DT_STRTAB in tags:
        strtab0 = _vaddr_to_offset(segments, tags[_DT_STRTAB])
        strsz0 = tags.get(_DT_STRSZ, 0)
        if strtab0 is not None and strsz0 \
                and strtab0 + strsz0 <= len(blob):
            def dynstr(offset: int) -> str | None:
                if offset >= strsz0:
                    return None
                start = strtab0 + offset
                end = blob.find(b"\x00", start, strtab0 + strsz0)
                if end == -1 or end - start > 512:
                    return None
                return blob[start:end].decode(
                    "utf-8", errors="replace")

            info.needed = tuple(
                s for s in (dynstr(o) for o in needed_offsets)
                if s)
            info.rpaths = tuple(
                s for s in (dynstr(o) for o in rpath_offsets)
                if s is not None)

    # Symbol names, for the canary + FORTIFY imports.
    if _DT_SYMTAB not in tags or _DT_STRTAB not in tags:
        return info
    symtab = _vaddr_to_offset(segments, tags[_DT_SYMTAB])
    strtab = _vaddr_to_offset(segments, tags[_DT_STRTAB])
    if symtab is None or strtab is None:
        return info
    strsz = tags.get(_DT_STRSZ, 0)
    syment = tags.get(_DT_SYMENT, 24 if ehdr.bits == 64 else 16)
    if not strsz or strtab + strsz > len(blob) \
            or syment < (24 if ehdr.bits == 64 else 16) \
            or syment > 256:
        return info
    total = _dynsym_count(blob, pre, ehdr.bits, tags, segments)
    if total is None or symtab + total * syment > len(blob):
        return info
    names = set()
    undefined = set()
    for i in range(total):
        at = symtab + i * syment
        name_off = struct.unpack_from(pre + "I", blob, at)[0]
        if name_off == 0 or name_off >= strsz:
            continue
        start = strtab + name_off
        end = blob.find(b"\x00", start, strtab + strsz)
        if end == -1 or end - start > 256:
            continue
        name = blob[start:end].decode("ascii", errors="replace")
        names.add(name)
        # st_shndx == SHN_UNDEF (0) is an import; a defined
        # symbol is this lib's own implementation. A lib that
        # defines its own strcpy is not importing the unbounded
        # one (AH149 false positive), while a defined
        # __stack_chk_fail still proves canary instrumentation.
        shndx_at = at + (6 if ehdr.bits == 64 else 14)
        if shndx_at + 2 <= len(blob) and struct.unpack_from(
                pre + "H", blob, shndx_at)[0] == 0:
            undefined.add(name)
    info.canary = "__stack_chk_fail" in names
    info.fortify_imports = sum(
        1 for n in names if n.startswith("__") and n.endswith("_chk")
        and n != "__stack_chk_fail")
    # Unbounded string imports (AH149). The _chk FORTIFY variants
    # are different names and don't land here; memcpy/memset are
    # length-taking and stay out.
    info.unsafe_imports = tuple(sorted(undefined & {
        "gets", "strcpy", "strcat", "stpcpy", "sprintf",
        "vsprintf"}))
    return info
