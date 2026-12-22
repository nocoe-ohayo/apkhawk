"""0.8.0: native hardening (AH116-AH118), deep links (AH033),
and app-extension scanning on the ipa side.

The .so fixtures are synthetic ELFs again — phdrs only, because
that's all these checks read. The interesting bug to not
reintroduce: 32-bit phdrs keep p_flags at a different offset
than 64-bit ones, and reading the wrong one makes every segment
look W+X."""

import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk import scan_path  # noqa: E402
from apkhawk.checks import run_manifest_checks  # noqa: E402
from apkhawk.elf import parse_elf  # noqa: E402
from apkhawk.manifest import manifest_from_tree  # noqa: E402
from apkhawk.axml import parse_xml_bytes  # noqa: E402
from apkhawk.models import Component, Manifest  # noqa: E402
from test_ipa import APP, build_ipa, macho  # noqa: E402
from test_native_16k import by_rule, make_apk  # noqa: E402

PT_LOAD, PT_GNU_RELRO, PT_GNU_STACK = 1, 0x6474E552, 0x6474E551
R, W, X = 4, 2, 1


def make_so(bits=64, endian="little", elf_type=3, segments=None):
    """segments: (p_type, p_flags, p_align). Default is the
    boring good case: RX load, RELRO, non-exec stack."""
    if segments is None:
        segments = [(PT_LOAD, R | X, 16384),
                    (PT_GNU_RELRO, R, 0),
                    (PT_GNU_STACK, R | W, 0)]
    pre = "<" if endian == "little" else ">"
    ehsize = 64 if bits == 64 else 52
    phsize = 56 if bits == 64 else 32
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1,
                                1 if endian == "little" else 2,
                                1, 0]) + b"\x00" * 8
    if bits == 64:
        ehdr = ident + struct.pack(
            pre + "HHIQQQIHHHHHH", elf_type, 183, 1, 0, ehsize, 0, 0,
            ehsize, phsize, len(segments), 0, 0, 0)
    else:
        ehdr = ident + struct.pack(
            pre + "HHIIIIIHHHHHH", elf_type, 40, 1, 0, ehsize, 0, 0,
            ehsize, phsize, len(segments), 0, 0, 0)
    phdrs = b""
    for p_type, flags, align in segments:
        if bits == 64:
            phdrs += struct.pack(pre + "IIQQQQQQ", p_type, flags,
                                 0, 0, 0, 0x100, 0x100, align)
        else:
            phdrs += struct.pack(pre + "IIIIIIII", p_type, 0, 0, 0,
                                 0x100, 0x100, flags, align)
    return ehdr + phdrs + b"\x00" * 64


class ElfHardeningParseTest(unittest.TestCase):
    def test_good_lib_parses_clean(self):
        elf = parse_elf(make_so())
        self.assertEqual(elf.elf_type, 3)
        self.assertTrue(elf.has_relro)
        self.assertEqual(elf.gnu_stack_flags, R | W)
        self.assertEqual(elf.wx_loads, 0)

    def test_32bit_flags_offset(self):
        # flags live at +24 in a 32-bit phdr, +4 in a 64-bit one.
        # get it wrong and p_offset (0 here, or worse) reads as
        # flags — this fixture would report a W+X load.
        for endian in ("little", "big"):
            elf = parse_elf(make_so(bits=32, endian=endian))
            self.assertEqual(elf.wx_loads, 0, endian)
            self.assertEqual(elf.gnu_stack_flags, R | W, endian)
            self.assertTrue(elf.has_relro, endian)


class NativeHardeningScanTest(unittest.TestCase):
    def scan(self, libs, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return scan_path(make_apk(tmp.name, libs, **kw))

    def test_good_lib_no_hardening_findings(self):
        result = self.scan({"lib/arm64-v8a/libok.so": make_so()},
                           align_offset=0)
        for rule in ("AH116", "AH117", "AH118"):
            self.assertEqual(by_rule(result, rule), [], rule)
        meta = result.metadata["native_hardening"]
        self.assertEqual(meta["checked"], 1)
        self.assertEqual(meta["no_relro"], [])

    def test_exec_stack_and_no_relro(self):
        blob = make_so(segments=[(PT_LOAD, R | X, 16384),
                                 (PT_GNU_STACK, R | W | X, 0)])
        result = self.scan({"lib/arm64-v8a/libold.so": blob},
                           stored=False)
        ah116 = by_rule(result, "AH116")
        self.assertEqual(len(ah116), 1)
        self.assertEqual(ah116[0].severity, "medium")
        self.assertIn("PT_GNU_STACK is executable", ah116[0].detail)
        self.assertEqual(len(by_rule(result, "AH117")), 1)
        meta = result.metadata["native_hardening"]
        self.assertEqual(meta["exec_stack_or_wx"],
                         ["lib/arm64-v8a/libold.so"])
        self.assertEqual(meta["no_relro"],
                         ["lib/arm64-v8a/libold.so"])

    def test_missing_gnu_stack_flagged(self):
        blob = make_so(segments=[(PT_LOAD, R | X, 16384),
                                 (PT_GNU_RELRO, R, 0)])
        result = self.scan({"lib/arm64-v8a/libx.so": blob},
                           stored=False)
        ah116 = by_rule(result, "AH116")
        self.assertEqual(len(ah116), 1)
        self.assertIn("no PT_GNU_STACK", ah116[0].detail)
        self.assertEqual(by_rule(result, "AH117"), [])

    def test_wx_load_is_high(self):
        blob = make_so(segments=[(PT_LOAD, R | W | X, 16384),
                                 (PT_GNU_RELRO, R, 0),
                                 (PT_GNU_STACK, R | W, 0)])
        result = self.scan({"lib/arm64-v8a/libwx.so": blob},
                           stored=False)
        ah116 = by_rule(result, "AH116")
        self.assertEqual(ah116[0].severity, "high")
        self.assertIn("W+X", ah116[0].detail)

    def test_not_dyn_flagged(self):
        result = self.scan(
            {"lib/arm64-v8a/libexec.so": make_so(elf_type=2)},
            stored=False)
        ah118 = by_rule(result, "AH118")
        self.assertEqual(len(ah118), 1)
        self.assertIn("ET_EXEC", ah118[0].detail)
        self.assertEqual(
            result.metadata["native_hardening"]["not_dyn"],
            ["lib/arm64-v8a/libexec.so"])

    def test_32bit_lib_hardening_checked_16k_skipped(self):
        # 16 KB rule exempts 32-bit; exec stack doesn't care.
        blob = make_so(bits=32, segments=[(PT_LOAD, R | X, 4096)])
        result = self.scan({"lib/armeabi-v7a/libold.so": blob},
                           stored=False)
        self.assertEqual(len(by_rule(result, "AH116")), 1)
        self.assertEqual(len(by_rule(result, "AH117")), 1)
        self.assertEqual(by_rule(result, "AH113"), [])
        self.assertEqual(
            result.metadata["page_size_16k"]["skipped_32bit"], 1)


def manifest_with_filter(filter_xml, exported="true",
                         permission=""):
    perm = f' android:permission="{permission}"' if permission else ""
    xml = f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.x">
      <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/>
      <application android:allowBackup="false">
        <activity android:name=".LinkActivity"
            android:exported="{exported}"{perm}>
          {filter_xml}
        </activity>
      </application>
    </manifest>"""
    return manifest_from_tree(parse_xml_bytes(xml.encode()))


def link_filter(scheme="https", host="example.com", auto=None,
                browsable=True):
    auto_attr = (f' android:autoVerify="{auto}"'
                 if auto is not None else "")
    cat = ('<category android:name="android.intent.category.BROWSABLE"/>'
           if browsable else "")
    return (f'<intent-filter{auto_attr}>'
            '<action android:name="android.intent.action.VIEW"/>'
            '<category android:name="android.intent.category.DEFAULT"/>'
            f'{cat}<data android:scheme="{scheme}" '
            f'android:host="{host}"/></intent-filter>')


def ah033(manifest):
    return [f for f in run_manifest_checks(manifest)
            if f.rule_id == "AH033"]


class DeepLinkTest(unittest.TestCase):
    def test_https_without_autoverify_medium(self):
        found = ah033(manifest_with_filter(link_filter()))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "medium")
        self.assertIn("https://example.com", found[0].title)

    def test_https_autoverify_quiet(self):
        self.assertEqual(
            ah033(manifest_with_filter(link_filter(auto="true"))), [])

    def test_http_autoverify_still_flagged(self):
        # app links don't verify over http, autoVerify or not
        found = ah033(manifest_with_filter(
            link_filter(scheme="http", auto="true")))
        self.assertEqual(len(found), 1)
        self.assertIn("only verify over https", found[0].detail)

    def test_custom_scheme_low(self):
        found = ah033(manifest_with_filter(
            link_filter(scheme="quicktorch", host="open")))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")

    def test_not_browsable_not_a_deep_link(self):
        self.assertEqual(ah033(manifest_with_filter(
            link_filter(browsable=False))), [])

    def test_exported_false_quiet(self):
        self.assertEqual(ah033(manifest_with_filter(
            link_filter(), exported="false")), [])

    def test_filters_not_mixed_together(self):
        # VIEW+BROWSABLE in one filter, https data in another:
        # that's not a browsable https link, don't invent one.
        xml = ('<intent-filter>'
               '<action android:name="android.intent.action.VIEW"/>'
               '<category android:name='
               '"android.intent.category.BROWSABLE"/></intent-filter>'
               '<intent-filter>'
               '<action android:name="android.intent.action.VIEW"/>'
               '<data android:scheme="https" '
               'android:host="example.com"/></intent-filter>')
        self.assertEqual(ah033(manifest_with_filter(xml)), [])

    def test_same_link_twice_one_finding(self):
        xml = link_filter() + link_filter()
        self.assertEqual(len(ah033(manifest_with_filter(xml))), 1)

    def test_component_without_filters_no_crash(self):
        # hand-built Component (library users) has no intent_filters
        m = Manifest(package="com.example.x", min_sdk=26,
                     target_sdk=35,
                     application={"allowBackup": False},
                     components=[Component(
                         "activity", ".A", {"exported": True},
                         actions=["android.intent.action.VIEW"],
                         categories=[
                             "android.intent.category.BROWSABLE"],
                         has_intent_filter=True,
                         data_schemes=["https"])])
        self.assertEqual(ah033(m), [])


APPEX = f"{APP}/PlugIns/Share.appex"


def appex_files(plist=None, signed=True, exe=None):
    base = {"CFBundleIdentifier": "com.example.quicktorch.share",
            "CFBundleName": "Share",
            "CFBundleExecutable": "Share"}
    files = {f"{APPEX}/Info.plist":
             plistlib.dumps({**base, **(plist or {})})}
    files[f"{APPEX}/Share"] = macho() if exe is None else exe
    if signed:
        files[f"{APPEX}/_CodeSignature/CodeResources"] = b"<plist/>"
    return files


class ExtensionScanTest(unittest.TestCase):
    def scan(self, extra):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return scan_path(build_ipa(Path(tmp.name) / "app.ipa",
                                   extra=extra))

    def test_clean_extension_no_findings(self):
        result = self.scan(appex_files())
        self.assertEqual(result.findings, [])
        checks = result.metadata["app_extension_checks"]
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]["name"], "Share.appex")
        self.assertEqual(checks[0]["bundle_id"],
                         "com.example.quicktorch.share")
        self.assertTrue(checks[0]["code_signature_present"])

    def test_extension_ats_off_flagged_with_name(self):
        result = self.scan(appex_files(
            {"NSAppTransportSecurity":
             {"NSAllowsArbitraryLoads": True}}))
        ah100 = [f for f in result.findings if f.rule_id == "AH100"]
        self.assertEqual(len(ah100), 1)
        self.assertIn("Share.appex", ah100[0].title)
        self.assertIn("PlugIns/Share.appex", ah100[0].evidence)

    def test_extension_unsigned_and_no_pie(self):
        result = self.scan(appex_files(signed=False,
                                       exe=macho(pie=False)))
        ah109 = [f for f in result.findings if f.rule_id == "AH109"]
        self.assertEqual(len(ah109), 1)
        self.assertEqual(ah109[0].severity, "medium")
        ah110 = [f for f in result.findings if f.rule_id == "AH110"]
        self.assertEqual(len(ah110), 1)
        self.assertIn("Share.appex", ah110[0].title)

    def test_broken_extension_plist_is_ah080_not_crash(self):
        result = self.scan({f"{APPEX}/Info.plist": b"not a plist"})
        ah080 = [f for f in result.findings if f.rule_id == "AH080"]
        self.assertTrue(any("Share.appex" in f.title for f in ah080))
        # main app still scanned fine
        self.assertEqual(result.manifest.package,
                         "com.example.quicktorch")

    def test_watch_app_plist_checked(self):
        watch = f"{APP}/Watch/TorchWatch.app"
        result = self.scan({
            f"{watch}/Info.plist": plistlib.dumps({
                "CFBundleIdentifier": "com.example.quicktorch.watch",
                "CFBundleExecutable": "TorchWatch",
                "NSAppTransportSecurity":
                    {"NSAllowsArbitraryLoads": True}}),
            f"{watch}/TorchWatch": macho(),
            f"{watch}/_CodeSignature/CodeResources": b"<plist/>"})
        ah100 = [f for f in result.findings if f.rule_id == "AH100"]
        self.assertEqual(len(ah100), 1)
        self.assertIn("TorchWatch.app", ah100[0].title)


if __name__ == "__main__":
    unittest.main()
