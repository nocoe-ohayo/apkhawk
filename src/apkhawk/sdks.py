"""Chinese-SDK fingerprinting for ``--sdks``, powered by cn-sdk-atlas.

Two data sources, in order:

1. If ``cn_sdk_atlas`` is importable (``pip install
   git+https://github.com/nocoe-ohayo/cn-sdk-atlas.git``), use its
   dataset — that's the living one and gets updates first.
2. Otherwise fall back to the slim snapshot bundled in
   ``apkhawk/data/sdks.json`` so the flag works offline with zero
   dependencies, like the rest of apkhawk.

Detection mirrors cn-sdk-atlas: dex class descriptors / dotted class
names for package prefixes (with boundaries, so ``com.kwai`` doesn't
substring-hit ``com.kwaishou`` and a bare string mention doesn't
count), ``lib/*/*.so`` filenames (glob-aware, generic libs excluded),
and manifest meta-data keys from the string pool. Shared meta-keys
only ever produce low-confidence candidates, never a hard claim.
"""

from __future__ import annotations

import fnmatch
import json
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ASCII_STR = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_STR = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

# Generic libraries anyone might bundle; matching one proves nothing.
GENERIC_SO = {
    "libsqlite.so", "libc++_shared.so", "libssl.so", "libcrypto.so",
    "libz.so", "libpng.so", "libjpeg.so", "libcurl.so", "libmmkv.so",
    "libnativeloader.so", "liblbs.so",
}


@dataclass
class SdkMatch:
    id: str
    name_zh: str
    name_en: str
    vendor: str
    category: str
    data_types: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    @property
    def confidence(self) -> str:
        kinds = {e.split(":", 1)[0] for e in self.evidence}
        if "meta-shared" in kinds and kinds <= {"meta", "meta-shared"}:
            return "low"
        if "package" in kinds or len(kinds - {"meta-shared"}) >= 2:
            return "high"
        return "medium"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name_zh": self.name_zh,
            "name_en": self.name_en,
            "vendor": self.vendor,
            "category": self.category,
            "data_types": list(self.data_types),
            "confidence": self.confidence,
            "evidence": list(self.evidence),
        }


def load_fingerprints() -> tuple[list[dict], str]:
    """Return (sdk dicts, source label). Prefers an installed
    cn-sdk-atlas; the bundled snapshot is the offline fallback."""
    try:
        from cn_sdk_atlas.detector import load_dataset

        return load_dataset(), "cn-sdk-atlas (installed)"
    except Exception:
        pass  # not installed, or its dataset moved — snapshot it is
    path = Path(__file__).resolve().parent / "data" / "sdks.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    label = f"embedded cn-sdk-atlas snapshot ({data.get('updated', '?')})"
    return data["sdks"], label


def _strings(blob: bytes) -> set[str]:
    out = {m.group().decode("ascii", "ignore") for m in _ASCII_STR.finditer(blob)}
    for m in _UTF16_STR.finditer(blob):
        try:
            out.add(m.group().decode("utf-16-le"))
        except UnicodeDecodeError:
            pass
    return out


_ATTR_VALUE = re.compile(rb"""=\s*(?:"([^"]*)"|'([^']*)')""")


def _manifest_strings(blob: bytes) -> set[str]:
    """String-pool view of a manifest, binary or plain.

    Binary AXML stores each string separately, so _strings recovers
    meta-data keys. Plain XML (apktool output) is one printable run
    per line — the whole line becomes a single "string" and no key
    ever equals it, which silently killed meta-data detection in
    bare-manifest mode. For plain XML, pull attribute values out
    explicitly."""
    out = _strings(blob)
    if blob.lstrip()[:1] == b"<":
        for m in _ATTR_VALUE.finditer(blob):
            value = m.group(1) if m.group(1) is not None else m.group(2)
            out.add(value.decode("utf-8", "ignore"))
    return out


def detect_sdks(dex_strings: set[str], manifest_strings: set[str],
                so_files: set[str],
                fingerprints: list[dict] | None = None) -> list[SdkMatch]:
    if fingerprints is None:
        fingerprints, _ = load_fingerprints()

    descriptors: list[str] = []
    dotted: list[str] = []
    for s in dex_strings:
        if s.startswith("L") and s.endswith(";") and "/" in s:
            descriptors.append(s[1:-1])
        elif re.fullmatch(r"[a-zA-Z_$][\w$]*(\.[a-zA-Z_$][\w$]*)+", s):
            dotted.append(s)
    descriptors.sort()
    dotted.sort()

    def _prefix_range(sorted_list: list[str], prefix: str):
        import bisect

        lo = bisect.bisect_left(sorted_list, prefix)
        while lo < len(sorted_list) and sorted_list[lo].startswith(prefix):
            yield sorted_list[lo]
            lo += 1

    def package_hit(prefix: str) -> bool:
        # Bisect into the sorted candidate lists instead of scanning
        # every dex string once per fingerprint prefix.
        slash = prefix.replace(".", "/")
        for d in _prefix_range(descriptors, slash):
            if d == slash or d[len(slash)] in "/$":
                return True
        for s in _prefix_range(dotted, prefix + "."):
            if s[len(prefix) + 1:len(prefix) + 2].isupper():
                return True
        return False

    matches: list[SdkMatch] = []
    raw: list[tuple[dict, SdkMatch]] = []
    for sdk in fingerprints:
        evidence: list[str] = []
        for prefix in sdk.get("package_prefixes", []):
            if package_hit(prefix):
                evidence.append(f"package:{prefix}")
        for so in sdk.get("so_files", []):
            if so in GENERIC_SO:
                continue
            for hit in sorted(fnmatch.filter(so_files, so)):
                evidence.append(f"so:{hit}")
        for key in sdk.get("meta_data_keys", []):
            if key in manifest_strings:
                evidence.append(f"meta:{key}")
        if evidence:
            match = SdkMatch(
                id=sdk["id"], name_zh=sdk.get("name_zh", ""),
                name_en=sdk.get("name_en", ""), vendor=sdk.get("vendor", ""),
                category=sdk.get("category", ""),
                data_types=list(sdk.get("data_types", [])),
                evidence=evidence,
            )
            matches.append(match)
            raw.append((sdk, match))

    # Shared meta-key handling, same as cn-sdk-atlas: a meta-only hit
    # whose key is already explained by a package-confirmed sibling SDK
    # is dropped; a meta-only group sharing keys is downgraded to
    # low-confidence candidates instead of asserted detections.
    confirmed_keys: set[str] = set()
    for sdk, m in raw:
        if any(e.startswith("package:") for e in m.evidence):
            confirmed_keys |= set(sdk.get("meta_data_keys", []))

    def meta_only_shared(m: SdkMatch) -> bool:
        hit_keys = {e[5:] for e in m.evidence if e.startswith("meta:")}
        return (bool(hit_keys) and len(hit_keys) == len(m.evidence)
                and hit_keys <= confirmed_keys)

    matches = [m for m in matches if not meta_only_shared(m)]

    meta_only = [m for m in matches
                 if m.evidence and all(e.startswith("meta:") for e in m.evidence)]
    for m in meta_only:
        hit_keys = {e[5:] for e in m.evidence}
        others = sorted({o.id for o in meta_only if o is not m
                         and hit_keys & {e[5:] for e in o.evidence}})
        if others:
            m.evidence.append(
                f"meta-shared:{','.join(sorted(hit_keys))} "
                f"(ambiguous, also matches {', '.join(others)})")

    matches.sort(key=lambda m: (m.category, m.id))
    return matches


# Bounds for the dex scan. The old implementation read each dex whole
# and extracted *every* printable string into a set: a 200 MB dex meant
# ~400 MB RSS and seconds of regex work for a flag that only needs to
# know whether ~100 known package prefixes appear. Now we stream the
# dex in chunks and search for the known prefixes directly, and cap
# total decompressed dex bytes so a zip-bomb dex can't run forever.
MAX_DEX_SCAN_BYTES = 128 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_CHUNK = 1024 * 1024


def _prefix_patterns(fingerprints: list[dict]):
    """Compiled (descriptor_re, dotted_re, overlap) searching dex bytes
    for exactly the fingerprint package prefixes, with the same
    boundary rules as detect_sdks: descriptor L<slash>/, L<slash>;
    or L<slash>$; dotted <prefix>.<Uppercase...> not preceded by a
    word char/dot/$ (so com.kwaishou never hits com.kwad and a bare
    package mention without a class name doesn't count)."""
    prefixes = sorted({p for sdk in fingerprints
                       for p in sdk.get("package_prefixes", [])},
                      key=len, reverse=True)
    if not prefixes:
        return None, None, 0
    # Trie-factored alternation: a flat 82-way alternation makes the
    # regex engine retry every prefix at every 'L' in the dex
    # (~75ms/MB); factoring shared roots (com/, cn/, ...) cuts that
    # by an order of magnitude.
    descriptor_re = re.compile(
        rb"L(" + _trie_regex([p.replace(".", "/") for p in prefixes])
        + rb")[/;$]")
    # No lookbehind here: it defeats the engine's literal-prefix
    # skipping and makes the dotted scan ~15x slower. The boundary
    # check (preceding byte not word/dot/$) happens in Python.
    dotted_re = re.compile(rb"(" + _trie_regex(prefixes) + rb")\.[A-Z]")
    overlap = max(len(p) for p in prefixes) + 4
    return descriptor_re, dotted_re, overlap


def _trie_regex(strings: list[str]) -> bytes:
    """Regex matching exactly one of `strings`, longest first where
    one is a prefix of another (greedy optional continuation, with
    backtracking so a shorter prefix still matches its boundary)."""
    root: dict = {}
    for s in strings:
        node = root
        for ch in s:
            node = node.setdefault(ch, {})
        node[""] = {}  # terminal marker

    def build(node: dict) -> bytes:
        alts = []
        for ch in sorted(k for k in node if k):
            alts.append(re.escape(ch.encode()) + build(node[ch]))
        if not alts:
            return b""
        body = alts[0] if len(alts) == 1 else b"(?:" + b"|".join(alts) + b")"
        if "" in node:  # a string ends here; continuation is optional
            return b"(?:" + body + b")?"
        return body

    return build(root)


def _scan_dex_stream(stream, descriptor_re, dotted_re, overlap: int,
                     budget: int,
                     declared_size: int | None = None
                     ) -> tuple[set[str], int, bool]:
    """Stream one dex entry; return (package prefixes hit, bytes read,
    truncated?). Chunk overlap keeps matches that straddle a boundary."""
    hits: set[str] = set()
    read_total = 0
    tail = b""
    truncated = False
    while True:
        if read_total >= budget:
            truncated = bool(stream.read(1))
            break
        # cap the read itself, not just the accounting afterwards;
        # declared+1 too -- zipfile decompresses the full request
        # before truncating to the declared size and CRC-failing,
        # so a lying header otherwise costs a chunk per copy,
        # charged to nobody when the exception skips accounting
        want = min(_CHUNK, budget - read_total)
        if declared_size is not None:
            want = min(want, declared_size + 1 - read_total)
        if want <= 0:
            break
        try:
            chunk = stream.read(want)
        except Exception as exc:
            exc.bytes_read = read_total + want  # type: ignore[attr-defined]
            raise
        if not chunk:
            break
        read_total += len(chunk)
        buf = tail + chunk
        for m in descriptor_re.finditer(buf):
            hits.add(m.group(1).decode().replace("/", "."))
        for m in dotted_re.finditer(buf):
            start = m.start(1)
            # Boundary: not part of a longer dotted name.
            if start == 0 or not (chr(buf[start - 1]).isalnum()
                                  or buf[start - 1] in b"_$."):
                hits.add(m.group(1).decode())
        tail = buf[-overlap:] if len(buf) > overlap else buf
    return hits, read_total, truncated


def detect_sdks_in_apk(path: str | Path) -> tuple[list[SdkMatch], str]:
    """Scan an APK zip for SDK fingerprints. Returns (matches, source)."""
    fingerprints, source = load_fingerprints()
    descriptor_re, dotted_re, overlap = _prefix_patterns(fingerprints)
    package_hits: set[str] = set()
    manifest_strings: set[str] = set()
    so_files: set[str] = set()
    dex_budget = MAX_DEX_SCAN_BYTES
    # manifest copies share ONE budget too. before, every duplicate
    # AndroidManifest.xml got a fresh 16MB read — duplicate the entry
    # a few thousand times and --sdks decompresses forever.
    manifest_budget = MAX_MANIFEST_BYTES
    dex_truncated = manifest_truncated = False
    unreadable = 0
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if len(infos) > 100_000:
            infos = infos[:100_000]
            dex_truncated = True
        for info in infos:
            name = info.filename
            base = name.rsplit("/", 1)[-1]
            try:
                if name.startswith("lib/") and base.endswith(".so"):
                    so_files.add(base)
                elif base.lower().endswith(".dex"):
                    # assets payload dex counts too, same as the
                    # AH090-AH096 scan; classes*.dex-only missed an
                    # SDK shipped as a dropped payload
                    if descriptor_re is None:
                        continue
                    if dex_budget <= 0:
                        dex_truncated = True
                        continue
                    # open(info), not open(name): name lookup always
                    # lands on the LAST duplicate copy
                    with zf.open(info) as stream:
                        hits, read_total, truncated = _scan_dex_stream(
                            stream, descriptor_re, dotted_re, overlap,
                            dex_budget,
                            declared_size=info.file_size)
                    package_hits |= hits
                    dex_budget -= read_total
                    dex_truncated = dex_truncated or truncated
                elif base == "AndroidManifest.xml":
                    if manifest_budget <= 0:
                        manifest_truncated = True
                        continue
                    with zf.open(info) as stream:
                        blob = stream.read(
                            min(manifest_budget, info.file_size) + 1)
                    if len(blob) > manifest_budget:
                        manifest_truncated = True
                        blob = blob[:manifest_budget]
                    manifest_budget -= len(blob)
                    manifest_strings |= _manifest_strings(blob)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError,
                    EOFError, OSError, zlib.error) as exc:
                # charge the failed read too, or lying headers
                # decompress for free, copy after copy
                charged = getattr(exc, "bytes_read", None)
                if base.lower().endswith(".dex"):
                    dex_budget -= charged if charged is not None \
                        else min(dex_budget, info.file_size + 1)
                elif base == "AndroidManifest.xml":
                    manifest_budget -= min(manifest_budget,
                                           info.file_size + 1)
                unreadable += 1   # corrupt copy, keep going, note it
    if dex_truncated:
        source += f" (dex scan capped at {MAX_DEX_SCAN_BYTES // (1024 * 1024)}MB)"
    if manifest_truncated:
        source += " (manifest scan capped)"
    if unreadable:
        source += f" ({unreadable} unreadable entr{'y' if unreadable == 1 else 'ies'} skipped)"
    # Feed the hits back through detect_sdks as synthetic descriptors
    # so evidence/confidence/shared-key rules stay in one place.
    dex_strings = {f"L{p.replace('.', '/')}/_;" for p in package_hits}
    return detect_sdks(dex_strings, manifest_strings, so_files,
                       fingerprints), source


def detect_sdks_in_manifest_bytes(blob: bytes,
                                  component_names: list[str],
                                  meta_data_keys: list[str] | None = None,
                                  ) -> tuple[list[SdkMatch], str]:
    """Bare-manifest mode: no dex, so only meta-data keys and component
    class names can testify. Weaker evidence, labelled as such by the
    confidence rules. meta_data_keys (parsed <meta-data> names) are
    the reliable source; attribute-value extraction covers the rest."""
    fingerprints, source = load_fingerprints()
    manifest_strings = _manifest_strings(blob[:MAX_MANIFEST_BYTES])
    manifest_strings |= set(meta_data_keys or [])
    return detect_sdks(set(component_names), manifest_strings, set(),
                       fingerprints), source
