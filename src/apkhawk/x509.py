"""Just enough X.509 / PKCS#7 to read a signing certificate.

The signing check used to stop at "is there a cert-shaped blob, does
it say Android Debug". That misses the stuff people actually ship by
accident: expired cert, SHA-1 signature, 1024-bit RSA key from a
keystore made in 2013. No crypto library here (zero deps is the
whole point), so this is a small bounds-checked DER reader that
pulls subject/issuer/validity/signature algorithm/public key out of
a certificate, and the certificates + signer identity out of the v1
PKCS#7 blob. It does not verify any signature. apksigner does that.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone


class _DerError(ValueError):
    pass


def _tlv(buf: bytes, off: int, end: int):
    """(tag, content_start, content_end, next_off) for one DER TLV.
    Rejects indefinite lengths and anything running past `end` —
    the input is an untrusted APK, lengths are lies until checked."""
    if off + 2 > end:
        raise _DerError("short tlv")
    tag = buf[off]
    if tag & 0x1F == 0x1F:
        raise _DerError("multi-byte tag")   # not in certs we read
    first = buf[off + 1]
    if first < 0x80:
        header, length = 2, first
    elif first == 0x80 or first > 0x84:
        raise _DerError("indefinite/absurd length")
    else:
        n = first & 0x7F
        if off + 2 + n > end:
            raise _DerError("short length")
        header = 2 + n
        length = int.from_bytes(buf[off + 2:off + 2 + n], "big")
    start = off + header
    if start + length > end:
        raise _DerError("content overruns buffer")
    return tag, start, start + length, start + length


def _children(buf: bytes, start: int, end: int):
    """[(tag, content_start, content_end, raw_start, raw_end), ...]
    covering [start, end) exactly, or _DerError."""
    out = []
    pos = start
    while pos < end:
        tag, cs, ce, nxt = _tlv(buf, pos, end)
        out.append((tag, cs, ce, pos, nxt))
        pos = nxt
        if len(out) > 512:
            raise _DerError("too many elements")
    if pos != end:
        raise _DerError("trailing bytes")
    return out


def _oid(buf: bytes, start: int, end: int) -> str:
    if start >= end:
        raise _DerError("empty oid")
    first = buf[start]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    value = 0
    pending = False
    for byte in buf[start + 1:end]:
        value = (value << 7) | (byte & 0x7F)
        pending = bool(byte & 0x80)
        if not pending:
            parts.append(value)
            value = 0
            if len(parts) > 32:
                raise _DerError("oid too long")
    if pending:
        raise _DerError("truncated oid arc")
    return ".".join(str(p) for p in parts)


def _int(buf: bytes, start: int, end: int) -> int:
    if start >= end or end - start > 512:
        raise _DerError("bad integer")
    return int.from_bytes(buf[start:end], "big", signed=True)


def _uint_bits(buf: bytes, start: int, end: int) -> int:
    raw = buf[start:end].lstrip(b"\x00")
    if not raw:
        return 0
    return (len(raw) - 1) * 8 + raw[0].bit_length()


def _time(tag: int, text: str) -> datetime:
    """UTCTime / GeneralizedTime -> aware UTC datetime."""
    body = text.strip()
    offset = timedelta(0)
    if body.endswith(("Z", "z")):
        body = body[:-1]
    else:
        for sign in ("+", "-"):
            if sign in body[8:]:
                cut = body.rindex(sign)
                zone = body[cut + 1:]
                body = body[:cut]
                if len(zone) not in (2, 4) or not zone.isdigit():
                    raise _DerError("bad time zone")
                hours = int(zone[:2])
                minutes = int(zone[2:]) if len(zone) == 4 else 0
                offset = timedelta(hours=hours, minutes=minutes)
                if sign == "-":
                    offset = -offset
                break
    if "." in body:      # fractional seconds, GeneralizedTime only
        body = body.split(".", 1)[0]
    if tag == 0x17:      # UTCTime YYMMDDHHMM[SS]
        if len(body) not in (10, 12) or not body.isdigit():
            raise _DerError("bad UTCTime")
        year = int(body[:2])
        year += 1900 if year >= 50 else 2000   # RFC 5280 window
        rest = body[2:]
    elif tag == 0x18:    # GeneralizedTime YYYYMMDDHHMM[SS]
        if len(body) not in (12, 14) or not body.isdigit():
            raise _DerError("bad GeneralizedTime")
        year = int(body[:4])
        rest = body[4:]
    else:
        raise _DerError("not a time tag")
    month, day, hour, minute = (int(rest[i:i + 2]) for i in (0, 2, 4, 6))
    second = int(rest[8:10]) if len(rest) == 10 else 0
    try:
        moment = datetime(year, month, day, hour, minute, second,
                          tzinfo=timezone.utc)
    except ValueError as exc:
        raise _DerError(str(exc)) from exc
    return moment - offset


_RDN_NAMES = {
    "2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber",
    "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.12": "title", "2.5.4.17": "postalCode",
    "2.5.4.42": "GN", "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
    "1.2.840.113549.1.9.1": "emailAddress",
}


def _directory_string(tag: int, raw: bytes) -> str:
    try:
        if tag == 0x0C:
            return raw.decode("utf-8")
        if tag in (0x13, 0x16, 0x1A, 0x19):   # printable/IA5/visible
            return raw.decode("ascii")
        if tag == 0x14:                        # teletex ~ latin-1
            return raw.decode("latin-1")
        if tag == 0x1E:                        # BMPString
            return raw.decode("utf-16-be")
        if tag == 0x1C:                        # UniversalString
            return raw.decode("utf-32-be")
    except (UnicodeDecodeError, ValueError):
        return ""
    return ""


def _name(buf: bytes, start: int, end: int) -> tuple[str, list]:
    """X.501 Name -> ("CN=..., O=...", [(attr, value), ...])."""
    rdns = []
    for tag, cs, ce, _rs, _re in _children(buf, start, end):
        if tag != 0x31:                        # RDN is a SET
            raise _DerError("rdn not a set")
        for atag, acs, ace, _ars, _are in _children(buf, cs, ce):
            if atag != 0x30:
                raise _DerError("attribute not a sequence")
            pair = _children(buf, acs, ace)
            if len(pair) != 2 or pair[0][0] != 0x06:
                raise _DerError("attribute shape")
            attr = _RDN_NAMES.get(_oid(buf, pair[0][1], pair[0][2]),
                                  _oid(buf, pair[0][1], pair[0][2]))
            value = _directory_string(pair[1][0],
                                      buf[pair[1][1]:pair[1][2]])
            value = "".join(c if c.isprintable() else " "
                            for c in value).strip()[:128]
            rdns.append((attr, value))
    rendered = ", ".join(f"{a}={v}" for a, v in rdns if v)
    return rendered[:256], rdns


# signature algorithm OID -> (name, digest). digest None = not a
# hash-and-sign scheme we grade (Ed25519 and friends are fine).
_SIG_ALGORITHMS = {
    "1.2.840.113549.1.1.2": ("md2WithRSAEncryption", "md2"),
    "1.2.840.113549.1.1.3": ("md4WithRSAEncryption", "md4"),
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", "md5"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "sha1"),
    "1.2.840.113549.1.1.14": ("sha224WithRSAEncryption", "sha224"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "sha256"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "sha384"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "sha512"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", None),  # digest in params
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "sha1"),
    "1.2.840.10045.4.3.1": ("ecdsa-with-SHA224", "sha224"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "sha256"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "sha512"),
    "1.2.840.10040.4.3": ("dsaWithSha1", "sha1"),
    "2.16.840.1.101.3.4.3.1": ("dsaWithSha224", "sha224"),
    "2.16.840.1.101.3.4.3.2": ("dsaWithSha256", "sha256"),
    "1.3.101.112": ("Ed25519", None),
    "1.3.101.113": ("Ed448", None),
}

_HASH_OIDS = {
    "1.2.840.113549.2.2": "md2", "1.2.840.113549.2.5": "md5",
    "1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.4": "sha224",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}

_EC_CURVES = {
    "1.2.840.10045.3.1.1": ("P-192", 192),
    "1.3.132.0.31": ("secp192k1", 192),
    "1.3.132.0.33": ("P-224", 224),
    "1.3.132.0.32": ("secp224k1", 224),
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}


def _algorithm(buf: bytes, start: int, end: int):
    """AlgorithmIdentifier SEQ -> (oid, params child or None)."""
    parts = _children(buf, start, end)
    if not parts or parts[0][0] != 0x06:
        raise _DerError("algorithm shape")
    params = parts[1] if len(parts) > 1 else None
    return _oid(buf, parts[0][1], parts[0][2]), params


def _pss_digest(buf: bytes, params) -> str | None:
    """RSASSA-PSS params: SEQ { [0] hashAlgorithm, [1] mgf, ... }.
    Absent [0] means SHA-1 by default, which is the trap."""
    if params is None or params[0] != 0x30:
        return "sha1"
    for tag, cs, ce, _rs, _re in _children(buf, params[1], params[2]):
        if tag != 0xA0:
            continue
        inner = _children(buf, cs, ce)
        if inner and inner[0][0] == 0x30:
            oid, _ = _algorithm(buf, inner[0][1], inner[0][2])
            return _HASH_OIDS.get(oid)
    return "sha1"


def _public_key(buf: bytes, start: int, end: int) -> dict:
    """subjectPublicKeyInfo -> {algorithm, bits, curve?}."""
    parts = _children(buf, start, end)
    if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x03:
        raise _DerError("spki shape")
    oid, params = _algorithm(buf, parts[0][1], parts[0][2])
    bits_start, bits_end = parts[1][1], parts[1][2]
    if bits_start >= bits_end or buf[bits_start] > 7:
        raise _DerError("spki bit string")
    key = buf[bits_start + 1:bits_end]     # skip unused-bits byte
    if oid in ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"):
        tag, cs, ce, nxt = _tlv(key, 0, len(key))
        if tag != 0x30 or nxt != len(key):
            raise _DerError("rsa key shape")
        numbers = _children(key, cs, ce)
        if len(numbers) != 2 or numbers[0][0] != 0x02:
            raise _DerError("rsa key shape")
        return {"algorithm": "RSA",
                "bits": _uint_bits(key, numbers[0][1], numbers[0][2])}
    if oid == "1.2.840.10045.2.1":
        curve, bits = None, None
        if params is not None and params[0] == 0x06:
            curve, bits = _EC_CURVES.get(
                _oid(buf, params[1], params[2]), (None, None))
        return {"algorithm": "EC", "bits": bits, "curve": curve}
    if oid == "1.2.840.10040.4.1":
        bits = None
        if params is not None and params[0] == 0x30:
            numbers = _children(buf, params[1], params[2])
            if numbers and numbers[0][0] == 0x02:
                bits = _uint_bits(buf, numbers[0][1], numbers[0][2])
        return {"algorithm": "DSA", "bits": bits}
    if oid == "1.3.101.112":
        return {"algorithm": "Ed25519", "bits": 256}
    if oid == "1.3.101.113":
        return {"algorithm": "Ed448", "bits": 448}
    return {"algorithm": oid, "bits": None}


def parse_certificate(blob: bytes) -> dict | None:
    """Certificate DER -> plain dict, or None if it doesn't parse.
    Never raises; a cert we can't read is reported as not checked
    by the caller, not silently treated as a good one."""
    try:
        tag, cs, ce, nxt = _tlv(blob, 0, len(blob))
        if tag != 0x30 or nxt != len(blob):
            return None
        outer = _children(blob, cs, ce)
        if len(outer) != 3 or outer[0][0] != 0x30 \
                or outer[1][0] != 0x30 or outer[2][0] != 0x03:
            return None
        sig_oid, sig_params = _algorithm(blob, outer[1][1], outer[1][2])
        tbs = _children(blob, outer[0][1], outer[0][2])
        pos = 0
        if tbs and tbs[0][0] == 0xA0:          # [0] version, v3 certs
            pos = 1
        # serial, signature, issuer, validity, subject, spki, ...
        if len(tbs) < pos + 6:
            return None
        serial_t, issuer_t = tbs[pos], tbs[pos + 2]
        validity_t, subject_t, spki_t = tbs[pos + 3], tbs[pos + 4], \
            tbs[pos + 5]
        if serial_t[0] != 0x02 or tbs[pos + 1][0] != 0x30 \
                or issuer_t[0] != 0x30 or validity_t[0] != 0x30 \
                or subject_t[0] != 0x30 or spki_t[0] != 0x30:
            return None
        inner_oid, _ = _algorithm(blob, tbs[pos + 1][1], tbs[pos + 1][2])
        if inner_oid != sig_oid:
            # tbs signature field must match the outer one; a cert
            # where they disagree is malformed, not a finding to grade
            return None
        validity = _children(blob, validity_t[1], validity_t[2])
        if len(validity) != 2:
            return None
        not_before = _time(validity[0][0],
                           blob[validity[0][1]:validity[0][2]]
                           .decode("ascii"))
        not_after = _time(validity[1][0],
                          blob[validity[1][1]:validity[1][2]]
                          .decode("ascii"))
        issuer, _ = _name(blob, issuer_t[1], issuer_t[2])
        subject, subject_rdns = _name(blob, subject_t[1], subject_t[2])
        name, digest = _SIG_ALGORITHMS.get(sig_oid, (sig_oid, None))
        if sig_oid == "1.2.840.113549.1.1.10":
            digest = _pss_digest(blob, sig_params)
        serial = _int(blob, serial_t[1], serial_t[2])
        return {
            "subject": subject,
            "issuer": issuer,
            "serial": format(serial & ((1 << 160) - 1), "x")
                      if serial >= 0 else str(serial),
            "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "signature_algorithm": name,
            "signature_digest": digest,
            "public_key": _public_key(blob, spki_t[1], spki_t[2]),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "self_signed": blob[issuer_t[3]:issuer_t[4]]
                           == blob[subject_t[3]:subject_t[4]],
            "debug": any(attr == "CN" and value == "Android Debug"
                         for attr, value in subject_rdns),
            # raw identity for PKCS#7 signer matching, caller strips it
            "_issuer_raw": blob[issuer_t[3]:issuer_t[4]],
            "_serial_int": serial,
        }
    except (_DerError, UnicodeDecodeError, IndexError, OverflowError):
        return None


_SIGNED_DATA_OID = "1.2.840.113549.1.7.2"


def parse_pkcs7(blob: bytes):
    """v1 .RSA blob -> (cert DER list, [(issuer_raw, serial), ...])
    or None when the structure doesn't parse at all. A parsed blob
    with zero certificates is returned as ([], [...]) — that's a
    real answer, the caller decides it doesn't count as signing."""
    try:
        blob = blob.rstrip(b"\r\n")
        tag, cs, ce, nxt = _tlv(blob, 0, len(blob))
        if tag != 0x30 or nxt != len(blob):
            return None
        content = _children(blob, cs, ce)
        if len(content) != 2 or content[0][0] != 0x06 \
                or _oid(blob, content[0][1], content[0][2]) \
                != _SIGNED_DATA_OID \
                or content[1][0] != 0xA0:
            return None
        signed = _children(blob, content[1][1], content[1][2])
        if len(signed) != 1 or signed[0][0] != 0x30:
            return None
        fields = _children(blob, signed[0][1], signed[0][2])
        # version, digestAlgorithms, contentInfo, [0] certs?,
        # [1] crls?, signerInfos
        if len(fields) < 4 or fields[-1][0] != 0x31:
            return None
        certs = []
        for field in fields[3:-1]:
            if field[0] != 0xA0:
                continue
            for ctag, _cs, _ce, rs, re_ in _children(
                    blob, field[1], field[2]):
                if ctag == 0x30:       # skip [1]/[2] attribute certs
                    certs.append(blob[rs:re_])
                if len(certs) > 64:
                    raise _DerError("too many certs")
        signers = []
        for stag, scs, sce, _rs, _re in _children(
                blob, fields[-1][1], fields[-1][2]):
            if stag != 0x30:
                continue
            info = _children(blob, scs, sce)
            if len(info) < 2 or info[1][0] != 0x30:
                continue               # [0] subjectKeyId form, skip
            ident = _children(blob, info[1][1], info[1][2])
            if len(ident) == 2 and ident[0][0] == 0x30 \
                    and ident[1][0] == 0x02:
                signers.append((blob[ident[0][3]:ident[0][4]],
                                _int(blob, ident[1][1], ident[1][2])))
        return certs, signers
    except (_DerError, UnicodeDecodeError, IndexError, OverflowError):
        return None
