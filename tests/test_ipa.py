"""IPA (iOS) support: AH100-AH112 plus the shared secret/endpoint
pass over the bundle. Fixtures are built in a temp dir — plistlib
for Info.plist (xml + binary), struct for Mach-O headers, a plist
wrapped in junk bytes for the provisioning profile."""

import datetime
import io
import json
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from apkhawk.cli import main as cli_main
from apkhawk.report import to_html, to_json, to_markdown, to_sarif, to_text
from apkhawk.scanner import scan_path

APP = "Payload/QuickTorch.app"


def macho(pie=True, cryptid=1, arch=0x0100000C, extra=b""):
    flags = 0x200000 if pie else 0
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, arch, 0, 2, 1, 20,
                         flags, 0)
    encryption = struct.pack("<IIIII", 0x2C, 20, 0, 0, cryptid)
    return header + encryption + extra


def fat_macho(slices):
    """slices: list of (arch, pie). Headers only, padded apart."""
    blobs = [macho(pie=pie, arch=arch) for arch, pie in slices]
    header_size = 8 + 20 * len(blobs)
    offsets, pos = [], header_size
    for blob in blobs:
        offsets.append(pos)
        pos += len(blob)
    out = [struct.pack(">II", 0xCAFEBABE, len(blobs))]
    for (arch, _pie), blob, offset in zip(slices, blobs, offsets):
        out.append(struct.pack(">IIIII", arch, 0, offset, len(blob), 0))
    out.extend(blobs)
    return b"".join(out)


BASE_PLIST = {
    "CFBundleIdentifier": "com.example.quicktorch",
    "CFBundleName": "QuickTorch",
    "CFBundleExecutable": "QuickTorch",
    "CFBundleShortVersionString": "3.2.1",
    "CFBundleVersion": "214",
    "MinimumOSVersion": "16.0",
}


def build_ipa(path, plist=None, *, binary_plist=True, exe=None,
              signed=True, profile=None, extra=None):
    plist = {**BASE_PLIST, **(plist or {})}
    fmt = plistlib.FMT_BINARY if binary_plist else plistlib.FMT_XML
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(f"{APP}/Info.plist", plistlib.dumps(plist, fmt=fmt))
        zf.writestr(f"{APP}/QuickTorch",
                    macho() if exe is None else exe)
        if signed:
            zf.writestr(f"{APP}/_CodeSignature/CodeResources", b"<plist/>")
        if profile is not None:
            zf.writestr(f"{APP}/embedded.mobileprovision",
                        b"\x30\x82cms-junk" + plistlib.dumps(profile)
                        + b"\x00\x00sig-junk")
        for name, blob in (extra or {}).items():
            zf.writestr(name, blob)
    return path


def ids(result):
    return {f.rule_id for f in result.findings}


class IpaScan(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def scan(self, plist=None, name="app.ipa", **kw):
        return scan_path(build_ipa(self.dir / name, plist, **kw))

    def test_clean_ipa_no_findings(self):
        result = self.scan()
        self.assertEqual(result.findings, [])
        self.assertEqual(result.score, 100)
        self.assertEqual(result.manifest.package,
                         "com.example.quicktorch")
        self.assertEqual(result.metadata["kind"], "ipa")
        self.assertTrue(result.metadata["code_signature_present"])
        self.assertTrue(result.metadata["macho"]["encrypted"])

    def test_xml_plist_also_parses(self):
        result = self.scan({"NSAppTransportSecurity":
                            {"NSAllowsArbitraryLoads": True}},
                           binary_plist=False)
        self.assertIn("AH100", ids(result))

    def test_ats_arbitrary_loads_high_and_suppresses_exceptions(self):
        result = self.scan({"NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSExceptionDomains": {"example.com": {
                "NSExceptionAllowsInsecureHTTPLoads": True}}}})
        self.assertIn("AH100", ids(result))
        self.assertNotIn("AH101", ids(result))
        ah100 = next(f for f in result.findings if f.rule_id == "AH100")
        self.assertEqual(ah100.severity, "high")

    def test_ats_exception_domain_http_and_weak_tls(self):
        result = self.scan({"NSAppTransportSecurity": {
            "NSExceptionDomains": {
                "api.example.com": {
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                    "NSIncludesSubdomains": True},
                "old.example.com": {
                    "NSExceptionMinimumTLSVersion": "TLSv1.0",
                    "NSExceptionRequiresForwardSecrecy": False},
                "fine.example.com": {
                    "NSExceptionMinimumTLSVersion": "TLSv1.2"}}}})
        ah101 = [f for f in result.findings if f.rule_id == "AH101"]
        self.assertEqual(len(ah101), 2)
        severities = {f.severity for f in ah101}
        self.assertEqual(severities, {"medium", "low"})
        self.assertTrue(any("api.example.com" in f.title for f in ah101))

    def test_ats_webcontent_and_local_networking(self):
        result = self.scan({"NSAppTransportSecurity": {
            "NSAllowsArbitraryLoadsInWebContent": True,
            "NSAllowsLocalNetworking": True}})
        ah102 = [f for f in result.findings if f.rule_id == "AH102"]
        self.assertEqual({f.severity for f in ah102}, {"medium", "low"})

    def test_profile_get_task_allow_and_aps(self):
        profile = {
            "Name": "dev profile",
            "ExpirationDate": datetime.datetime(2025, 1, 1),
            "ProvisionedDevices": ["udid-1", "udid-2"],
            "Entitlements": {"get-task-allow": True,
                             "aps-environment": "development"}}
        result = self.scan(profile=profile)
        self.assertTrue({"AH103", "AH104", "AH108"} <= ids(result))
        ah103 = next(f for f in result.findings if f.rule_id == "AH103")
        self.assertEqual(ah103.severity, "high")
        meta = result.metadata["provisioning_profiles"][0]
        self.assertEqual(meta["provisioned_devices"], 2)
        self.assertTrue(meta["expired"])
        self.assertTrue(meta["get_task_allow"])

    def test_profile_production_entitlements_quiet(self):
        profile = {"Name": "adhoc",
                   "Entitlements": {"get-task-allow": False,
                                    "aps-environment": "production"}}
        result = self.scan(profile=profile)
        self.assertIn("AH108", ids(result))
        self.assertNotIn("AH103", ids(result))
        self.assertNotIn("AH104", ids(result))

    def test_unparseable_profile_still_flagged(self):
        result = self.scan(extra={
            f"{APP}/embedded.mobileprovision": b"not a profile at all"})
        self.assertIn("AH108", ids(result))

    def test_file_sharing_and_documents_in_place(self):
        result = self.scan({"UIFileSharingEnabled": True,
                            "LSSupportsOpeningDocumentsInPlace": True})
        ah105 = [f for f in result.findings if f.rule_id == "AH105"]
        self.assertEqual({f.severity for f in ah105}, {"medium", "low"})

    def test_url_scheme_and_privacy_inventory(self):
        result = self.scan({
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["quicktorch"]}],
            "NSCameraUsageDescription": "torch",
            "NSLocationWhenInUseUsageDescription": "ads"})
        self.assertIn("AH106", ids(result))
        ah107 = next(f for f in result.findings if f.rule_id == "AH107")
        self.assertEqual(ah107.severity, "info")
        self.assertIn("NSCameraUsageDescription", ah107.detail)
        # privacy keys ride along as the manifest permission list
        self.assertEqual(result.manifest.permissions,
                         ["NSCameraUsageDescription",
                          "NSLocationWhenInUseUsageDescription"])
        self.assertEqual(result.manifest.components[0].name,
                         "quicktorch://")

    def test_no_code_signature_high(self):
        result = self.scan(signed=False)
        ah109 = next(f for f in result.findings if f.rule_id == "AH109")
        self.assertEqual(ah109.severity, "high")
        self.assertFalse(result.metadata["code_signature_present"])

    def test_macho_no_pie(self):
        result = self.scan(exe=macho(pie=False))
        ah110 = next(f for f in result.findings if f.rule_id == "AH110")
        self.assertEqual(ah110.severity, "medium")
        self.assertIn("arm64", ah110.detail)

    def test_fat_macho_one_slice_no_pie(self):
        result = self.scan(exe=fat_macho([(0x0100000C, True),
                                          (0x01000007, False)]))
        ah110 = [f for f in result.findings if f.rule_id == "AH110"]
        self.assertEqual(len(ah110), 1)
        self.assertIn("x86_64", ah110[0].detail)
        self.assertEqual(len(result.metadata["macho"]["slices"]), 2)

    def test_executable_not_macho_is_info_not_silence(self):
        result = self.scan(exe=b"#!/bin/sh\necho hi\n")
        self.assertIn("AH080", ids(result))
        self.assertNotIn("AH110", ids(result))

    def test_missing_executable_is_incomplete(self):
        path = self.dir / "noexe.ipa"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr(f"{APP}/Info.plist",
                        plistlib.dumps(BASE_PLIST,
                                       fmt=plistlib.FMT_BINARY))
            zf.writestr(f"{APP}/_CodeSignature/CodeResources", b"x")
        result = scan_path(path)
        self.assertIn("AH080", ids(result))

    def test_old_minimum_os(self):
        self.assertIn("AH111", ids(self.scan({"MinimumOSVersion": "12.0"})))
        self.assertNotIn("AH111",
                         ids(self.scan({"MinimumOSVersion": "15.0"},
                                       name="b.ipa")))

    def test_key_files(self):
        result = self.scan(extra={f"{APP}/signing.p12": b"x",
                                  f"{APP}/tls.key": b"x",
                                  f"{APP}/ca.pem": b"x",
                                  f"{APP}/cert.cer": b"x"})
        ah112 = [f for f in result.findings if f.rule_id == "AH112"]
        self.assertEqual({f.severity for f in ah112},
                         {"high", "medium", "low"})
        self.assertEqual(len(ah112), 3)  # .cer is a public cert, skip

    def test_secret_and_http_in_bundle(self):
        exe = macho(extra=b"http://api.example.com/v1\x00"
                          b"AKIAIOSFODNN7EXAMPLE\x00")
        result = self.scan(exe=exe)
        self.assertIn("AH050", ids(result))
        self.assertIn("AH056", ids(result))
        ah056 = next(f for f in result.findings if f.rule_id == "AH056")
        self.assertIn("api.example.com", ah056.evidence)
        self.assertIn("app bundle", ah056.detail)

    def test_plist_doctype_http_not_flagged(self):
        # XML plist DOCTYPE points at apple.com over http; every
        # plist has it, it is never fetched, must not fire AH056.
        result = self.scan(binary_plist=False)
        self.assertNotIn("AH056", ids(result))

    def test_google_service_plist_key_downgraded(self):
        key = "AIza" + "A" * 35
        result = self.scan(extra={
            f"{APP}/GoogleService-Info.plist":
                plistlib.dumps({"API_KEY": key})})
        ah051 = [f for f in result.findings if f.rule_id == "AH051"]
        self.assertEqual(len(ah051), 1)
        self.assertEqual(ah051[0].severity, "low")

    def test_endpoints_and_sdks_flags(self):
        exe = macho(extra=b"https://api.example.com/v1\x00")
        path = build_ipa(self.dir / "ep.ipa", exe=exe)
        result = scan_path(path, include_endpoints=True,
                           include_sdks=True)
        self.assertTrue(any(e["host"] == "api.example.com"
                            for e in result.endpoints))
        self.assertEqual(result.sdks, [])
        self.assertIn("Android-only", result.sdk_source)

    def test_no_secrets_flag(self):
        exe = macho(extra=b"AKIAIOSFODNN7EXAMPLE\x00")
        path = build_ipa(self.dir / "ns.ipa", exe=exe)
        self.assertNotIn("AH050",
                         ids(scan_path(path, scan_secrets=False)))

    def test_duplicate_info_plist_copies_all_scanned(self):
        path = self.dir / "dup.ipa"
        clean = plistlib.dumps(BASE_PLIST, fmt=plistlib.FMT_BINARY)
        sketchy = plistlib.dumps(
            {**BASE_PLIST, "NSAppTransportSecurity":
             {"NSAllowsArbitraryLoads": True}}, fmt=plistlib.FMT_BINARY)
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr(f"{APP}/Info.plist", sketchy)  # buried copy
            zf.writestr(f"{APP}/Info.plist", clean)    # reader-visible
            zf.writestr(f"{APP}/QuickTorch", macho())
            zf.writestr(f"{APP}/_CodeSignature/CodeResources", b"x")
        result = scan_path(path)
        self.assertIn("AH100", ids(result))
        self.assertIn("AH080", ids(result))  # duplicate-entry note

    def test_renamed_zip_sniffed_as_ipa(self):
        path = build_ipa(self.dir / "app.zip")
        self.assertEqual(scan_path(path).metadata["kind"], "ipa")

    def test_not_an_ipa_errors(self):
        path = self.dir / "junk.ipa"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("readme.txt", "hi")
        with self.assertRaises(ValueError):
            scan_path(path)

    def test_malformed_plist_errors_not_traceback(self):
        path = self.dir / "bad.ipa"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr(f"{APP}/Info.plist", b"bplist00garbagegarbage")
        with self.assertRaises(ValueError):
            scan_path(path)

    def test_reports_render_for_ipa(self):
        result = self.scan({"NSAppTransportSecurity":
                            {"NSAllowsArbitraryLoads": True},
                            "MinimumOSVersion": "12.0"})
        text = to_text(result)
        self.assertIn("ios min 12.0", text)
        self.assertNotIn("min None", text)
        self.assertIn("ios min 12.0", to_markdown(result))
        self.assertIn("ios min 12.0", to_html(result))
        doc = json.loads(to_json(result))
        self.assertEqual(doc["metadata"]["kind"], "ipa")
        sarif = json.loads(to_sarif(result))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        self.assertTrue(any("ios" in r["properties"]["tags"]
                            for r in rules))

    def test_cli_fail_on_and_exit_codes(self):
        path = build_ipa(self.dir / "cli.ipa",
                         {"NSAppTransportSecurity":
                          {"NSAllowsArbitraryLoads": True}})
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main([str(path)]), 0)
            self.assertEqual(
                cli_main([str(path), "--fail-on", "high"]), 1)

    def test_diff_two_ipas(self):
        old = build_ipa(self.dir / "old.ipa")
        new = build_ipa(self.dir / "new.ipa",
                        {"NSCameraUsageDescription": "torch"})
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli_main(["diff", str(old), str(new)])
        self.assertEqual(code, 0)
        self.assertIn("NSCameraUsageDescription", out.getvalue())


if __name__ == "__main__":
    unittest.main()
