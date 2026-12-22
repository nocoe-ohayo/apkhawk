"""ELF header + program header parsing, just enough to answer one
question: is this .so aligned for 16 KB pages?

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
class ElfInfo:
    bits: int                 # 32 or 64, from EI_CLASS
    endian: str               # "little" or "big", from EI_DATA
    machine: int              # e_machine, raw
    loads: list[LoadSegment] = field(default_factory=list)


@dataclass
class _Ehdr:
    bits: int
    endian: str
    machine: int
    phoff: int
    phentsize: int
    phnum: int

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
    machine = struct.unpack_from(pre + "H", head, 18)[0]
    if bits == 64:
        phoff = struct.unpack_from(pre + "Q", head, 32)[0]
        phentsize, phnum = struct.unpack_from(pre + "HH", head, 54)
    else:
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
    ehdr = _Ehdr(bits, endian, machine, phoff, phentsize, phnum)
    if ehdr.table_end > file_size:
        raise ElfError("program header table past end of file")
    if phnum * phentsize > MAX_PHDR_TABLE_BYTES:
        raise ElfError("program header table absurdly large")
    return ehdr


def read_loads(head: bytes, ehdr: _Ehdr) -> list[LoadSegment]:
    """PT_LOAD segments from a prefix that covers the phdr table.

    Caller guarantees len(head) >= ehdr.table_end (or the file
    lied while streaming, which shows up here as truncation).
    """
    if len(head) < ehdr.table_end:
        raise ElfError("truncated program header table")
    pre = "<" if ehdr.endian == "little" else ">"
    loads = []
    for i in range(ehdr.phnum):
        off = ehdr.phoff + i * ehdr.phentsize
        p_type = struct.unpack_from(pre + "I", head, off)[0]
        if p_type != PT_LOAD:
            continue
        if ehdr.bits == 64:
            p_offset, p_vaddr = struct.unpack_from(pre + "QQ", head, off + 8)
            p_align = struct.unpack_from(pre + "Q", head, off + 48)[0]
        else:
            p_offset, p_vaddr = struct.unpack_from(pre + "II", head, off + 4)
            p_align = struct.unpack_from(pre + "I", head, off + 28)[0]
        loads.append(LoadSegment(p_offset, p_vaddr, p_align))
    return loads


def parse_elf(blob: bytes) -> ElfInfo:
    """Whole-file convenience wrapper (tests, small files)."""
    ehdr = read_ehdr(blob, len(blob))
    return ElfInfo(ehdr.bits, ehdr.endian, ehdr.machine,
                   read_loads(blob, ehdr))
