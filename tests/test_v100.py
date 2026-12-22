"""0.10.0: signing certificate deep read (AH063-AH066).

Before this the signing check stopped at "cert-shaped blob present,
does it say Android Debug" — an expired SHA-1 1024-bit cert sailed
through. Tests build real DER certificates / PKCS#7 blobs (fake
signature bytes, real structure) so the parser is exercised the way
a real keystore would exercise it. Also verified by hand against
openssl-generated RSA/EC certs + PKCS#7 during development.
"""

import struct
import sys
import tempfile
import unittest
import warnings
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.x509 import parse_certificate, parse_pkcs7  # noqa: E402
from axml_builder import build_axml  # noqa: E402


# ---- tiny DER builder ---------------------------------------------------

def der(tag, content):
    if len(content) < 128:
        return bytes([tag, len(content)]) + content
    raw = len(content).to_bytes((len(content).bit_length() + 7) // 8,
                                 "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + content


def seq(*parts):
    return der(0x30, b"".join(parts))


def set_of(*parts):
    return der(0x31, b"".join(parts))


def oid(text):
    nums = [int(n) for n in text.split(".")]
    out = bytes([nums[0] * 40 + nums[1]])
    for num in nums[2:]:
        chunk = [num & 0x7F]
        num >>= 7
        while num:
            chunk.append(0x80 | (num & 0x7F))
            num >>= 7
        out += bytes(reversed(chunk))
    return der(0x06, out)


def integer(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return der(0x02, raw)


def utf8(text):
    return der(0x0C, text.encode())


def name(cn, org=None):
    rdns = [set_of(seq(oid("2.5.4.3"), utf8(cn)))]
    if org:
        rdns.append(set_of(seq(oid("2.5.4.10"), utf8(org))))
    return seq(*rdns)


def der_time(moment, generalized=False):
    if generalized or moment.year >= 2050:
        return der(0x18, moment.strftime("%Y%m%d%H%M%SZ").encode())
    return der(0x17, moment.strftime("%y%m%d%H%M%SZ").encode())


_SIG_OIDS = {
    "md5": "1.2.840.113549.1.1.4",
    "sha1": "1.2.840.113549.1.1.5",
    "sha256": "1.2.840.113549.1.1.11",
    "ecdsa-sha1": "1.2.840.10045.4.1",
    "ecdsa-sha256": "1.2.840.10045.4.3.2",
    "pss": "1.2.840.113549.1.1.10",
}


def sig_alg(kind):
    if kind.startswith("ecdsa") or kind == "pss":
        return seq(oid(_SIG_OIDS[kind]))
    return seq(oid(_SIG_OIDS[kind]), der(0x05, b""))


def spki(key):
    kind, bits = key
    if kind == "RSA":
        modulus = (1 << (bits - 1)) | 1
        pub = seq(integer(modulus), integer(65537))
        return seq(seq(oid("1.2.840.113549.1.1.1"), der(0x05, b"")),
                   der(0x03, b"\x00" + pub))
    curves = {192: "1.2.840.10045.3.1.1", 224: "1.3.132.0.33",
              256: "1.2.840.10045.3.1.7", 384: "1.3.132.0.34"}
    point = b"\x04" + b"\x11" * (bits // 4)
    return seq(seq(oid("1.2.840.10045.2.1"), oid(curves[bits])),
               der(0x03, b"\x00" + point))


NOW = datetime.now(timezone.utc)


def make_cert(cn="release", org=None, issuer_cn=None, serial=7,
              not_before=None, not_after=None, sig="sha256",
              key=("RSA", 2048)):
    not_before = not_before or (NOW - timedelta(days=365))
    not_after = not_after or (NOW + timedelta(days=3650))
    alg = sig_alg(sig)
    tbs = seq(
        der(0xA0, integer(2)),
        integer(serial),
        alg,
        name(issuer_cn or cn, org),
        seq(der_time(not_before), der_time(not_after)),
        name(cn, org),
        spki(key),
    )
    return seq(tbs, alg, der(0x03, b"\x00" + b"\x5a" * 64))


def make_pkcs7(certs, signer_cn="release", signer_serial=7,
               signer_org=None):
    signer_info = seq(
        integer(1),
        seq(name(signer_cn, signer_org), integer(signer_serial)),
        sig_alg("sha256"),
        seq(oid("1.2.840.113549.1.1.1"), der(0x05, b"")),
        der(0x04, b"\x5a" * 64),
    )
    signed_data = seq(
        integer(1),
        set_of(sig_alg("sha256")),
        seq(oid("1.2.840.113549.1.7.1")),
        der(0xA0, b"".join(certs)),
        set_of(signer_info),
    )
    return seq(oid("1.2.840.113549.1.7.2"), der(0xA0, signed_data))


def v1_entries(cert, **kw):
    return [
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
        ("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n\r\n"),
        ("META-INF/CERT.RSA", make_pkcs7([cert], **kw)),
    ]


def _lp(blob):
    return struct.pack("<I", len(blob)) + blob


def signer_value(certs, lineage=False):
    attrs = _lp(struct.pack("<I", 0x3BA06F8C) + b"lineage") \
        if lineage else b""
    signed = _lp(b"") + _lp(b"".join(_lp(c) for c in certs)) \
        + _lp(attrs)
    signer = _lp(signed) + _lp(b"") + _lp(b"")
    return _lp(signer)


V2, V3 = 0x7109871A, 0xF05368C0


def scan(entries=(), pairs=()):
    manifest = build_axml(("manifest", {"package": "com.example.x"}, [
        ("uses-sdk", {"minSdkVersion": 26, "targetSdkVersion": 35}, []),
        ("application", {"allowBackup": False}, []),
    ]))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "app.apk"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("AndroidManifest.xml", manifest)
                for entry_name, blob in entries:
                    zf.writestr(entry_name, blob)
        if pairs:
            data = path.read_bytes()
            eocd = data.rfind(b"PK\x05\x06")
            _size, cd_off = struct.unpack_from("<II", data, eocd + 12)
            pair_blob = b"".join(
                struct.pack("<QI", 4 + len(v), pid) + v
                for pid, v in pairs)
            block_size = len(pair_blob) + 24
            block = (struct.pack("<Q", block_size) + pair_blob
                     + struct.pack("<Q", block_size)
                     + b"APK Sig Block 42")
            out = bytearray(data[:cd_off] + block + data[cd_off:])
            struct.pack_into("<I", out, eocd + len(block) + 16,
                             cd_off + len(block))
            path.write_bytes(bytes(out))
        return scan_path(path)


def by_rule(result, rule):
    return [f for f in result.findings if f.rule_id == rule]


def cert_meta(result):
    return result.metadata["signing"]["certificates"]


class ValidityTest(unittest.TestCase):
    def test_expired_cert_medium(self):
        cert = make_cert(not_before=NOW - timedelta(days=4000),
                         not_after=NOW - timedelta(days=30))
        result = scan(pairs=[(V2, signer_value([cert]))])
        hits = by_rule(result, "AH063")
        self.assertEqual([f.severity for f in hits], ["medium"])
        self.assertIn("expired", hits[0].title)
        self.assertEqual(cert_meta(result)[0]["sources"], ["v2"])

    def test_not_yet_valid_medium(self):
        cert = make_cert(not_before=NOW + timedelta(days=365),
                         not_after=NOW + timedelta(days=4000))
        result = scan(pairs=[(V2, signer_value([cert]))])
        hits = by_rule(result, "AH063")
        self.assertEqual([f.severity for f in hits], ["medium"])
        self.assertIn("not yet valid", hits[0].title)

    def test_expiring_within_90_days_low(self):
        cert = make_cert(not_after=NOW + timedelta(days=30))
        result = scan(pairs=[(V2, signer_value([cert]))])
        self.assertEqual([f.severity for f in by_rule(result, "AH063")],
                         ["low"])

    def test_healthy_cert_no_cert_findings(self):
        result = scan(pairs=[(V2, signer_value([make_cert()]))])
        for rule in ("AH063", "AH064", "AH065", "AH066"):
            self.assertFalse(by_rule(result, rule), rule)
        self.assertFalse([f for f in by_rule(result, "AH080")
                          if "certificate" in f.title])
        meta = cert_meta(result)
        self.assertEqual(len(meta), 1)
        self.assertEqual(meta[0]["subject"], "CN=release")
        self.assertTrue(meta[0]["self_signed"])
        self.assertEqual(len(meta[0]["sha256"]), 64)
        self.assertEqual(meta[0]["public_key"],
                         {"algorithm": "RSA", "bits": 2048})


class WeakCryptoTest(unittest.TestCase):
    def test_sha1_medium_md5_high(self):
        for sig, severity in (("sha1", "medium"), ("md5", "high"),
                              ("ecdsa-sha1", "medium")):
            with self.subTest(sig=sig):
                key = ("EC", 256) if sig.startswith("ecdsa") \
                    else ("RSA", 2048)
                cert = make_cert(sig=sig, key=key)
                result = scan(pairs=[(V2, signer_value([cert]))])
                self.assertEqual(
                    [f.severity for f in by_rule(result, "AH064")],
                    [severity])

    def test_pss_without_params_defaults_to_sha1(self):
        # RSASSA-PSS with no parameters means SHA-1 by spec default;
        # that trap is exactly why the digest is read from params.
        cert = make_cert(sig="pss")
        result = scan(pairs=[(V2, signer_value([cert]))])
        self.assertTrue(by_rule(result, "AH064"))
        self.assertEqual(cert_meta(result)[0]["signature_digest"],
                         "sha1")

    def test_small_rsa_and_ec_keys(self):
        cases = [(("RSA", 1024), "high"), (("RSA", 1536), "medium"),
                 (("EC", 192), "medium")]
        for key, severity in cases:
            with self.subTest(key=key):
                sig = "ecdsa-sha256" if key[0] == "EC" else "sha256"
                cert = make_cert(sig=sig, key=key)
                result = scan(pairs=[(V2, signer_value([cert]))])
                self.assertEqual(
                    [f.severity for f in by_rule(result, "AH065")],
                    [severity])

    def test_big_enough_keys_not_flagged(self):
        for key, sig in ((("RSA", 2048), "sha256"),
                         (("RSA", 4096), "sha256"),
                         (("EC", 224), "ecdsa-sha256"),
                         (("EC", 256), "ecdsa-sha256")):
            with self.subTest(key=key):
                cert = make_cert(sig=sig, key=key)
                result = scan(pairs=[(V2, signer_value([cert]))])
                self.assertFalse(by_rule(result, "AH065"))


class SchemeTest(unittest.TestCase):
    def test_v1_cert_deep_read(self):
        cert = make_cert(sig="sha1", key=("RSA", 1024),
                         not_after=NOW - timedelta(days=1),
                         not_before=NOW - timedelta(days=4000))
        result = scan(entries=v1_entries(cert))
        for rule in ("AH063", "AH064", "AH065"):
            self.assertTrue(by_rule(result, rule), rule)
        self.assertEqual(cert_meta(result)[0]["sources"], ["v1"])
        self.assertTrue(by_rule(result, "AH061"))   # v1 only, as before

    def test_same_cert_v1_and_v2_deduped_no_mismatch(self):
        cert = make_cert()
        result = scan(entries=v1_entries(cert),
                      pairs=[(V2, signer_value([cert]))])
        self.assertFalse(by_rule(result, "AH066"))
        self.assertEqual(len(cert_meta(result)), 1)
        self.assertEqual(cert_meta(result)[0]["sources"], ["v1", "v2"])

    def test_different_v1_v2_signers_high(self):
        result = scan(entries=v1_entries(make_cert(cn="old")),
                      pairs=[(V2, signer_value([make_cert(cn="new")]))])
        hits = by_rule(result, "AH066")
        self.assertEqual([f.severity for f in hits], ["high"])
        self.assertEqual(len(cert_meta(result)), 2)

    def test_rotation_lineage_suppresses_mismatch(self):
        old, new = make_cert(cn="old"), make_cert(cn="new")
        result = scan(entries=v1_entries(old),
                      pairs=[(V2, signer_value([new])),
                             (V3, signer_value([new], lineage=True))])
        self.assertFalse(by_rule(result, "AH066"))
        self.assertTrue(result.metadata["signing"]["rotation_lineage"])

    def test_v1_chain_cert_is_not_the_signer(self):
        # PKCS#7 carrying signer + chain: SignerInfo issuer/serial
        # picks the signer, so the extra chain cert doesn't read as
        # a second signer mismatching v2.
        signer = make_cert(cn="release", serial=7)
        chain = make_cert(cn="ca", serial=99)
        entries = [
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
            ("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n\r\n"),
            ("META-INF/CERT.RSA", make_pkcs7([chain, signer])),
        ]
        result = scan(entries=entries,
                      pairs=[(V2, signer_value([signer]))])
        self.assertFalse(by_rule(result, "AH066"))
        self.assertEqual(len(cert_meta(result)), 2)

    def test_pkcs7_with_zero_certs_is_not_v1_signing(self):
        entries = [
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n\r\n"),
            ("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n\r\n"),
            ("META-INF/CERT.RSA", make_pkcs7([])),
        ]
        result = scan(entries=entries)
        self.assertFalse(by_rule(result, "AH061"))
        self.assertTrue(by_rule(result, "AH062"))
        self.assertEqual(
            result.metadata["signing"]["v1_signature_files"], [])

    def test_unparseable_cert_still_signs_but_says_not_checked(self):
        fake = seq(seq(b"cert"))     # DER-shaped, not a real cert
        result = scan(pairs=[(V2, signer_value([fake]))])
        self.assertTrue(result.metadata["signing"]["v2_or_newer_block"])
        self.assertFalse(by_rule(result, "AH063"))
        hits = [f for f in by_rule(result, "AH080")
                if "certificate not parsed" in f.title]
        self.assertEqual(len(hits), 1)
        self.assertEqual(
            result.metadata["signing"]["unparsed_certificates"], 1)

    def test_duplicate_cert_counted_once(self):
        cert = make_cert()
        result = scan(pairs=[(V2, signer_value([cert, cert]))])
        self.assertEqual(len(cert_meta(result)), 1)
        self.assertEqual(
            result.metadata["signing"]["unparsed_certificates"], 0)


class DebugCertTest(unittest.TestCase):
    def test_parsed_debug_subject_still_high(self):
        cert = make_cert(cn="Android Debug", org="Android")
        result = scan(pairs=[(V2, signer_value([cert]))])
        self.assertTrue(by_rule(result, "AH060"))

    def test_android_debug_elsewhere_is_not_debug_cert(self):
        # Parsed certs are judged on subject CN: an org literally
        # named "Android Debug" or a debug issuer doesn't make this
        # the well-known debug key.
        for cert in (make_cert(cn="release", org="Android Debug"),
                     make_cert(cn="release",
                               issuer_cn="Android Debug")):
            result = scan(pairs=[(V2, signer_value([cert]))])
            self.assertFalse(by_rule(result, "AH060"))
            self.assertFalse(
                result.metadata["signing"]["debug_certificate"])


class ParserTest(unittest.TestCase):
    def test_generalized_time_and_timezone_offset(self):
        cert = make_cert(not_before=datetime(2049, 1, 1,
                                             tzinfo=timezone.utc),
                         not_after=datetime(2055, 6, 1,
                                            tzinfo=timezone.utc))
        parsed = parse_certificate(cert)
        self.assertEqual(parsed["not_before"], "2049-01-01T00:00:00Z")
        self.assertEqual(parsed["not_after"], "2055-06-01T00:00:00Z")

    def test_truncations_never_raise(self):
        cert = make_cert()
        for cut in range(0, len(cert), 17):
            parse_certificate(cert[:cut])   # dict or None, no raise
        blob = make_pkcs7([cert])
        for cut in range(0, len(blob), 13):
            parse_pkcs7(blob[:cut])

    def test_garbage_is_none_not_crash(self):
        self.assertIsNone(parse_certificate(b""))
        self.assertIsNone(parse_certificate(b"\x30\x03\x02\x01\x05"))
        self.assertIsNone(parse_pkcs7(b"not pkcs7"))


if __name__ == "__main__":
    unittest.main()
