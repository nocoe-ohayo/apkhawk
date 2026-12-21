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

    def package_hit(prefix: str) -> bool:
        slash = prefix.replace(".", "/")
        for d in descriptors:
            if d == slash or d.startswith(slash + "/") or d.startswith(slash + "$"):
                return True
        for s in dotted:
            if s.startswith(prefix + "."):
                rest = s[len(prefix) + 1:]
                if rest[:1].isupper():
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


def detect_sdks_in_apk(path: str | Path) -> tuple[list[SdkMatch], str]:
    """Scan an APK zip for SDK fingerprints. Returns (matches, source)."""
    dex_strings: set[str] = set()
    manifest_strings: set[str] = set()
    so_files: set[str] = set()
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            base = name.rsplit("/", 1)[-1]
            if name.startswith("lib/") and base.endswith(".so"):
                so_files.add(base)
            elif re.fullmatch(r"classes\d*\.dex", base):
                dex_strings |= _strings(zf.read(name))
            elif base == "AndroidManifest.xml":
                manifest_strings |= _strings(zf.read(name))
    fingerprints, source = load_fingerprints()
    return detect_sdks(dex_strings, manifest_strings, so_files,
                       fingerprints), source


def detect_sdks_in_manifest_bytes(blob: bytes,
                                  component_names: list[str]) -> tuple[list[SdkMatch], str]:
    """Bare-manifest mode: no dex, so only meta-data keys and component
    class names can testify. Weaker evidence, labelled as such by the
    confidence rules."""
    fingerprints, source = load_fingerprints()
    return detect_sdks(set(component_names), _strings(blob), set(),
                       fingerprints), source
