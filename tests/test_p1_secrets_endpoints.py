"""P1: expanded secret patterns + --endpoints inventory.

All credential-shaped strings below are invented fixtures, built by
concatenation so this file itself doesn't trip secret scanners.
"""

import base64
import io
import json
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apkhawk import scan_path  # noqa: E402
from apkhawk.cli import main as cli_main  # noqa: E402
from apkhawk.report import (to_html, to_json, to_markdown,  # noqa: E402
                            to_sarif, to_text)

ANDROID = "http://schemas.android.com/apk/res/android"
CLEAN = ('<application android:allowBackup="false" '
         'android:usesCleartextTraffic="false" '
         'android:networkSecurityConfig="@xml/network_security_config">{}</application>')


def manifest_xml(body: str) -> bytes:
    return (f'<manifest xmlns:android="{ANDROID}" '
            f'package="com.example.x" android:versionCode="1" '
            f'android:versionName="1.0">'
            f'<uses-sdk android:minSdkVersion="26" '
            f'android:targetSdkVersion="35"/>{body}</manifest>').encode()


def make_apk(tmp: Path, entries=None, body=None) -> Path:
    path = tmp / "app.apk"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml",
                    manifest_xml(body if body is not None
                                 else CLEAN.format("")))
        for name, blob in (entries or {}).items():
            zf.writestr(name, blob)
    return path


def scan_entries(entries, **kwargs):
    with tempfile.TemporaryDirectory() as tmp:
        return scan_path(make_apk(Path(tmp), entries), **kwargs)


def by_rule(result, rule):
    return [f for f in result.findings if f.rule_id == rule]


BODY = "a1B2c3D4e5F6g7H8i9J0kL1m2N3o4P5q6R7s8T9"
STRIPE_LIVE = "sk_" + "live_" + BODY[:24]
STRIPE_TEST = "sk_" + "test_" + BODY[:24]
STRIPE_PUB = "pk_" + "live_" + BODY[:24]
TELEGRAM = "123456789:" + "AA" + BODY[:33]
FIREBASE_KEY = "AIza" + BODY[:35]
FCM_KEY = "AAAA" + BODY[:7] + ":APA91b" + (BODY * 3)[:100]
SENDGRID = "SG." + BODY[:22] + "." + (BODY * 2)[:43]
GITHUB_PAT = "github_" + "pat_" + (BODY * 3)[:82]
SLACK_WEBHOOK = ("https://hooks.slack.com/services/T012AB3CD4E/"
                 "B012AB3CD4E/" + BODY[:24])
DISCORD_WEBHOOK = ("https://discord.com/api/webhooks/"
                   "123456789012345678/" + (BODY * 2)[:68])


def make_jwt(payload: dict) -> str:
    def seg(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return (seg({"alg": "HS256", "typ": "JWT"}) + "." + seg(payload)
            + "." + BODY[:43])


JWT = make_jwt({"sub": "42", "exp": 4102444800})


class VendorSecretPatternsTest(unittest.TestCase):
    def test_stripe_live_high_test_medium_publishable_ignored(self):
        result = scan_entries({"classes.dex": (
            f"{STRIPE_LIVE} {STRIPE_TEST} {STRIPE_PUB}").encode()})
        hits = by_rule(result, "AH057")
        severities = {f.title: f.severity for f in hits}
        self.assertTrue(any("live" in t and s == "high"
                            for t, s in severities.items()))
        self.assertTrue(any("test" in t and s == "medium"
                            for t, s in severities.items()))
        self.assertFalse(any("publishable" in t for t in severities))
        blob = to_json(result)
        for secret in (STRIPE_LIVE, STRIPE_TEST):
            self.assertNotIn(secret, blob)

    def test_telegram_fcm_sendgrid_github_pat(self):
        result = scan_entries({"assets/config.txt": " ".join(
            [TELEGRAM, FCM_KEY, SENDGRID, GITHUB_PAT]).encode()})
        titles = " ".join(f.title for f in result.findings)
        self.assertIn("telegram bot token", titles)
        self.assertIn("firebase cloud messaging", titles)
        self.assertIn("sendgrid", titles)
        self.assertIn("github fine-grained", titles)
        blob = to_json(result) + to_text(result)
        for secret in (TELEGRAM, FCM_KEY, SENDGRID, GITHUB_PAT):
            self.assertNotIn(secret, blob)

    def test_webhooks_and_basic_auth_url(self):
        result = scan_entries({"classes.dex": (
            f"{SLACK_WEBHOOK} {DISCORD_WEBHOOK} "
            "https://svc-user:s3cr3t-value@api.internal.corp.net/v1"
        ).encode()})
        hits = by_rule(result, "AH059")
        titles = " ".join(f.title for f in hits)
        self.assertIn("slack webhook", titles)
        self.assertIn("discord webhook", titles)
        self.assertIn("password embedded", titles)
        blob = to_json(result)
        self.assertNotIn(BODY[:24], blob)
        self.assertNotIn("s3cr3t-value", blob)

    def test_jwt_validated_medium(self):
        result = scan_entries({"classes.dex": JWT.encode()})
        hits = by_rule(result, "AH058")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, "medium")
        self.assertNotIn(JWT, to_json(result))

    def test_false_positive_controls(self):
        # Documentation fixtures, demo JWT, invalid JWT shape, short
        # lookalikes and template basic-auth must not flag.
        demo_jwt = make_jwt({"sub": "1234567890", "name": "John Doe"})
        junk = [
            "sk_" + "live_example_" + BODY[:20],
            "sk_" + "live_short",
            "12345:AA" + BODY[:20],          # telegram id too short
            "eyJ" + BODY[:20] + "." + BODY[:20] + "." + BODY[:20],
            demo_jwt,
            "https://user:password@example.com/login",
            "https://user:${DB_PASSWORD}@db.example.net/",
            'api_key = "aaaaaaaaaaaaaaaa"',
            'secret = "abcabcabcabcabca"',
        ]
        result = scan_entries({"assets/readme.txt":
                               "\n".join(junk).encode()})
        self.assertEqual(by_rule(result, "AH057"), [])
        self.assertEqual(by_rule(result, "AH058"), [])
        self.assertEqual(by_rule(result, "AH059"), [])
        self.assertEqual(by_rule(result, "AH055"), [])

    def test_firebase_key_low_in_google_services_high_elsewhere(self):
        config = json.dumps({"client": [{"api_key": [
            {"current_key": FIREBASE_KEY}]}]}).encode()
        result = scan_entries({"assets/google-services.json": config})
        hits = by_rule(result, "AH051")
        self.assertEqual([f.severity for f in hits], ["low"])

        result = scan_entries({"classes.dex": FIREBASE_KEY.encode()})
        hits = by_rule(result, "AH051")
        self.assertEqual([f.severity for f in hits], ["high"])
        self.assertNotIn(FIREBASE_KEY, to_json(result))

    def test_manifest_meta_data_new_shapes(self):
        body = CLEAN.format(
            f'<meta-data android:name="TELEGRAM_BOT" '
            f'android:value="{TELEGRAM}"/>'
            f'<meta-data android:name="com.google.firebase.API_KEY" '
            f'android:value="{FIREBASE_KEY}"/>'
            f'<meta-data android:name="STRIPE_KEY" '
            f'android:value="{STRIPE_TEST}"/>')
        with tempfile.TemporaryDirectory() as tmp:
            result = scan_path(make_apk(Path(tmp), body=body))
        telegram = by_rule(result, "AH057")
        self.assertTrue(any("telegram" in f.title
                            and f.severity == "high" for f in telegram))
        self.assertTrue(any("stripe test" in f.title
                            and f.severity == "medium" for f in telegram))
        firebase = by_rule(result, "AH051")
        self.assertEqual([f.severity for f in firebase], ["low"])
        self.assertNotIn(TELEGRAM, to_json(result))


DEX_WITH_ENDPOINTS = (
    b"https://api.example.net/v1/users?token=supersecretvalue&page=2 "
    b"http://192.168.1.10:8080/admin "
    b"wss://socket.example.net:443/stream "
    b"https://user:s3cr3t-value@db.example.net:8443/x "
    b"https://api.telegram.org/bot" + TELEGRAM.encode() + b"/sendMessage "
    b"http://schemas.android.com/apk/res/android "
    b"com.example.somepackage "
    b"203.0.113.7:9000 "
    b"assets.example.net:8443/static "
)


class EndpointsTest(unittest.TestCase):
    def scan(self, **kwargs):
        return scan_entries(
            {"classes.dex": DEX_WITH_ENDPOINTS,
             "assets/config.json":
                 b'{"base": "https://api.example.net/v1/users'
                 b'?page=2&token=supersecretvalue"}',
             "res/xml/network_security_config.xml": (
                 b'<?xml version="1.0" encoding="utf-8"?>'
                 b'<network-security-config><domain-config>'
                 b'<domain includeSubdomains="true">'
                 b'cdn.example.net</domain>'
                 b'</domain-config></network-security-config>')},
            **kwargs)

    def test_inventory_contents_and_redaction(self):
        result = self.scan(include_endpoints=True)
        endpoints = {e["endpoint"]: e for e in result.endpoints}
        api = endpoints["https://api.example.net/v1/users"
                        "?page=2&token=***"]
        self.assertEqual(api["host"], "api.example.net")
        self.assertEqual(api["count"], 2)  # dex + config.json
        self.assertFalse(api["cleartext"])

        cleartext = endpoints["http://192.168.1.10:8080/admin"]
        self.assertTrue(cleartext["cleartext"])
        self.assertTrue(cleartext["private"])
        self.assertEqual(cleartext["port"], 8080)

        # Default port normalized away.
        self.assertIn("wss://socket.example.net/stream", endpoints)
        # Bare IP and bare host:port/path.
        self.assertEqual(endpoints["203.0.113.7:9000"]["kind"], "ip")
        self.assertEqual(
            endpoints["assets.example.net:8443/static"]["kind"], "host")
        # NSC <domain> with no scheme/port/path.
        cdn = endpoints["cdn.example.net"]
        self.assertIn("network-security-config", cdn["sources"][0])

        # Namespace URIs and package names are not endpoints.
        self.assertFalse(any("schemas.android.com" in e
                             for e in endpoints))
        self.assertFalse(any("somepackage" in e for e in endpoints))

        blob = to_json(result) + to_text(result)
        self.assertNotIn("supersecretvalue", blob)
        self.assertNotIn("s3cr3t-value", blob)
        self.assertNotIn(TELEGRAM, blob)
        self.assertIn("user:***@", blob)

    def test_dex_string_after_url_not_swallowed(self):
        # dex string data is NUL-terminated and the next string
        # follows immediately; the url match used to eat it.
        result = scan_entries(
            {"classes.dex":
             b"\x1ahttps://api.example.net/v1\x00\x07proceed\x00"},
            include_endpoints=True)
        endpoints = [e["endpoint"] for e in result.endpoints]
        self.assertIn("https://api.example.net/v1", endpoints)
        self.assertFalse(any("proceed" in e for e in endpoints))

    def test_binary_garbage_is_not_an_endpoint(self):
        # random asset bytes can look like host/path; invalid utf-8
        # in the path gives it away
        result = scan_entries(
            {"assets/blob.bin": b"ezyh.pp/\xff\xfe\xfdabc"},
            include_endpoints=True)
        self.assertEqual(result.endpoints, [])

    def test_endpoints_do_not_change_score_or_findings(self):
        plain = self.scan()
        with_endpoints = self.scan(include_endpoints=True)
        self.assertEqual(plain.endpoints, [])
        self.assertEqual(plain.score, with_endpoints.score)
        self.assertEqual(
            [(f.rule_id, f.title) for f in plain.findings],
            [(f.rule_id, f.title) for f in with_endpoints.findings])
        self.assertNotIn("Endpoints (", to_text(plain))

    def test_endpoints_with_no_secrets(self):
        result = self.scan(include_endpoints=True, scan_secrets=False)
        self.assertTrue(result.endpoints)
        self.assertEqual(by_rule(result, "AH057"), [])

    def test_all_formats_carry_inventory(self):
        result = self.scan(include_endpoints=True)
        self.assertIn("Endpoints (", to_text(result))
        self.assertIn("## Endpoints", to_markdown(result))
        self.assertIn("Endpoints (", to_html(result))
        payload = json.loads(to_json(result))
        self.assertTrue(payload["endpoints"])
        sarif = json.loads(to_sarif(result))
        results = sarif["runs"][0]["results"]
        summary = [r for r in results if r["ruleId"] == "ENDPOINTS"]
        self.assertEqual(len(summary), 1)
        self.assertTrue(summary[0]["properties"]["endpoints"])

    def test_cli_flag_and_manifest_meta_data(self):
        body = CLEAN.format(
            '<meta-data android:name="API_BASE" '
            'android:value="https://meta.example.net/v2"/>')
        with tempfile.TemporaryDirectory() as tmp:
            apk = make_apk(Path(tmp), body=body)
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main([str(apk), "--endpoints",
                                 "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            endpoints = {e["endpoint"]: e for e in payload["endpoints"]}
            self.assertIn("https://meta.example.net/v2", endpoints)
            self.assertIn("meta-data:API_BASE",
                          endpoints["https://meta.example.net/v2"]
                          ["sources"][0])


if __name__ == "__main__":
    unittest.main()
