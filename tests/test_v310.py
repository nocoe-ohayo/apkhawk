"""v0.31: frida hook generation from findings.

Target selection and escaping are the risky parts: hook only what
evidence named, and never let a crafted package/evidence string
become JS code. No device here, so nothing claims a hook fired.
"""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from dex_builder import build_dex  # noqa: E402

from apkhawk.cli import main  # noqa: E402
from apkhawk.dynamic import frida_script, select_hooks  # noqa: E402
from apkhawk.models import Finding, Manifest, ScanResult  # noqa: E402
from apkhawk.scanner import scan_path  # noqa: E402

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.quicktorch"
    android:versionCode="1" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
    <application android:label="torch" android:debuggable="true"/>
</manifest>
"""


def result_with(*findings, package="com.example.quicktorch"):
    return ScanResult(
        target="app.apk",
        manifest=Manifest(package=package),
        findings=list(findings),
        metadata={"kind": "apk"})


def targets_js(script):
    line = next(l for l in script.splitlines()
                if l.startswith("var TARGETS = "))
    return json.loads(line[len("var TARGETS = "):].rstrip(";"))


class FridaSelectionTests(unittest.TestCase):
    def test_only_named_apis_hook(self):
        result = result_with(Finding(
            "AH090", "medium", "exec", "d",
            "java.lang.Runtime.exec (classes.dex)", "fix"))
        targets, unhooked = select_hooks(result)
        self.assertEqual(
            [(t.cls, t.method) for t in targets],
            [("java.lang.Runtime", "exec")])
        self.assertEqual(unhooked, [])
        # ProcessBuilder is in the catalog but was not named.
        self.assertNotIn("ProcessBuilder", frida_script(result))

    def test_subclass_via_hooks_resolved_api(self):
        result = result_with(Finding(
            "AH092", "medium", "webview", "d",
            "android.webkit.WebView.addJavascriptInterface via "
            "com.example.MyWebView.addJavascriptInterface "
            "(classes.dex)", "fix"))
        targets, _ = select_hooks(result)
        self.assertEqual([(t.cls, t.method) for t in targets],
                         [("android.webkit.WebView",
                           "addJavascriptInterface")])

    def test_constructor_becomes_dollar_init(self):
        result = result_with(Finding(
            "AH091", "medium", "dyn", "d",
            "dalvik.system.DexClassLoader.<init> (classes.dex)", "f"))
        targets, _ = select_hooks(result)
        self.assertEqual(targets[0].method, "$init")

    def test_manifest_finding_unhooked_not_invented(self):
        result = result_with(Finding(
            "AH001", "critical", "debuggable", "d",
            "application/@debuggable=true", "fix"))
        targets, unhooked = select_hooks(result)
        self.assertEqual(targets, [])
        self.assertEqual(unhooked, ["AH001"])
        self.assertIn("no hook for : AH001", frida_script(result))

    def test_plus_n_more_tail_names_nothing(self):
        result = result_with(Finding(
            "AH090", "medium", "exec", "d",
            "java.lang.Runtime.exec (classes.dex); +5 more", "f"))
        targets, _ = select_hooks(result)
        self.assertEqual(len(targets), 1)

    def test_crypto_algo_becomes_filter(self):
        result = result_with(Finding(
            "AH093", "medium", "weak", "d",
            'Cipher.getInstance("DES")-shaped string (classes.dex); '
            'MessageDigest.getInstance("MD5")-shaped string '
            "(classes.dex)", "f"))
        targets, _ = select_hooks(result)
        got = {(t.cls, t.filter_kind, t.filter_value) for t in targets}
        self.assertEqual(got, {
            ("javax.crypto.Cipher", "contains-ci", "DES"),
            ("java.security.MessageDigest", "contains-ci", "MD5")})

    def test_crypto_algo_with_quote_junk_rejected(self):
        # Evidence is attacker-shaped input. An algo string that
        # isn't algo-shaped must not reach the script at all.
        result = result_with(Finding(
            "AH093", "medium", "weak", "d",
            'Cipher.getInstance("DES");evil()//")-shaped string', "f"))
        targets, unhooked = select_hooks(result)
        self.assertEqual(targets, [])
        self.assertEqual(unhooked, ["AH093"])
        self.assertNotIn("evil", frida_script(result))

    def test_content_uri_hooks_resolver_verbs_with_prefix(self):
        result = result_with(Finding(
            "AH133", "medium", "provider", "d",
            "content://sms (classes.dex)", "f"))
        targets, _ = select_hooks(result)
        self.assertEqual({t.method for t in targets},
                         {"query", "insert", "update", "delete"})
        self.assertTrue(all(t.filter_kind == "prefix"
                            and t.filter_value == "content://sms"
                            for t in targets))

    def test_su_hooks_filtered_and_deduped_against_ah090(self):
        only_su = result_with(Finding(
            "AH192", "medium", "root", "d",
            'string "/system/bin/su" (classes.dex)', "f"))
        targets, _ = select_hooks(only_su)
        self.assertEqual({(t.cls, t.filter_kind) for t in targets},
                         {("java.lang.Runtime", "su"),
                          ("java.lang.ProcessBuilder", "su")})
        both = result_with(
            Finding("AH090", "medium", "exec", "d",
                    "java.lang.Runtime.exec (classes.dex)", "f"),
            Finding("AH192", "medium", "root", "d",
                    'string "su" (classes.dex)', "f"))
        targets, _ = select_hooks(both)
        runtime = [t for t in targets if t.cls == "java.lang.Runtime"]
        self.assertEqual(len(runtime), 1)
        self.assertEqual(runtime[0].filter_kind, "")

    def test_rule_and_severity_filters(self):
        result = result_with(
            Finding("AH090", "medium", "exec", "d",
                    "java.lang.Runtime.exec (classes.dex)", "f"),
            Finding("AH099", "medium", "sms", "d",
                    "android.telephony.SmsManager.sendTextMessage "
                    "(classes.dex)", "f"))
        targets, _ = select_hooks(result, rules={"AH099"})
        self.assertEqual([t.rule_id for t in targets], ["AH099"])
        targets, _ = select_hooks(result, min_severity="high")
        self.assertEqual(targets, [])

    def test_all_is_explicit_and_bigger(self):
        result = result_with()
        targets, _ = select_hooks(result, include_all=True)
        self.assertGreater(len(targets), 50)
        self.assertIn("whole catalog", frida_script(
            result, include_all=True))


class FridaEscapingTests(unittest.TestCase):
    def test_crafted_package_cannot_break_out(self):
        evil = 'x"; process.exit(1); //'
        result = result_with(
            Finding("AH090", "medium", "exec", "d",
                    "java.lang.Runtime.exec (classes.dex)", "f"),
            package=evil)
        script = frida_script(result)
        # Spawn hint falls back to a placeholder package, and the
        # evil string only survives flattened inside a comment.
        self.assertIn("frida -U -f com.example.app", script)
        for line in script.splitlines():
            if "process.exit" in line:
                self.assertTrue(line.lstrip().startswith("//"), line)

    def test_newline_in_target_name_flattened(self):
        result = result_with()
        result.target = "a.apk\nvar hacked = 1;//"
        script = frida_script(result)
        self.assertNotIn("\nvar hacked", script)

    def test_full_args_flag(self):
        result = result_with()
        self.assertIn("var FULL_ARGS = false;", frida_script(result))
        self.assertIn("var FULL_ARGS = true;",
                      frida_script(result, full_args=True))

    def test_targets_payload_is_plain_json(self):
        result = result_with(Finding(
            "AH090", "medium", "exec", "d",
            "java.lang.Runtime.exec (classes.dex)", "f"))
        payload = targets_js(frida_script(result))
        self.assertEqual(payload, [{
            "rule": "AH090", "cls": "java.lang.Runtime",
            "method": "exec", "filterKind": "", "filterValue": ""}])

    @unittest.skipUnless(shutil.which("node"), "node not around")
    def test_generated_js_parses(self):
        result = result_with(
            Finding("AH090", "medium", "exec", "d",
                    "java.lang.Runtime.exec (classes.dex)", "f"),
            Finding("AH093", "medium", "weak", "d",
                    'Cipher.getInstance("AES/ECB/PKCS5Padding")'
                    "-shaped string (classes.dex)", "f"),
            Finding("AH133", "medium", "provider", "d",
                    "content://com.android.contacts (classes.dex)",
                    "f"),
            package='weird";\npackage')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hooks.js"
            path.write_text(frida_script(result), encoding="utf-8")
            proc = subprocess.run(
                ["node", "--check", str(path)],
                capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class FridaCliTests(unittest.TestCase):
    def _apk(self, tmp, methods):
        path = Path(tmp) / "app.apk"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("AndroidManifest.xml", MANIFEST)
            zf.writestr("classes.dex", build_dex(methods=methods))
        return path

    def test_end_to_end_from_real_dex_refs(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = self._apk(tmp, [
                ("Ljava/lang/Runtime;", "exec"),
                ("Landroid/telephony/SmsManager;", "sendTextMessage"),
            ])
            out = Path(tmp) / "hooks.js"
            self.assertEqual(main(["frida", str(apk), "-o", str(out)]), 0)
            script = out.read_text(encoding="utf-8")
        payload = targets_js(script)
        self.assertEqual({(p["rule"], p["method"]) for p in payload},
                         {("AH090", "exec"),
                          ("AH099", "sendTextMessage")})
        self.assertIn("frida -U -f com.example.quicktorch", script)
        self.assertIn("not\n//               verified on a real device",
                      script)

    def test_clean_apk_watches_nothing_but_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = self._apk(tmp, [("Ljava/lang/Object;", "toString")])
            out = Path(tmp) / "hooks.js"
            self.assertEqual(main(["frida", str(apk), "-o", str(out)]), 0)
            self.assertEqual(targets_js(out.read_text()), [])

    def test_refuses_to_overwrite_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = self._apk(tmp, [("Ljava/lang/Runtime;", "exec")])
            self.assertEqual(
                main(["frida", str(apk), "-o", str(apk)]), 2)

    def test_ipa_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipa = Path(tmp) / "app.ipa"
            with zipfile.ZipFile(ipa, "w") as zf:
                zf.writestr("Payload/App.app/Info.plist",
                            b'<?xml version="1.0"?><plist><dict>'
                            b"<key>CFBundleIdentifier</key>"
                            b"<string>com.example.app</string>"
                            b"</dict></plist>")
            self.assertEqual(main(["frida", str(ipa)]), 2)

    def test_scan_result_roundtrip(self):
        # scan_path on the fixture really produces AH090, so the
        # selection above isn't testing against invented evidence.
        with tempfile.TemporaryDirectory() as tmp:
            apk = self._apk(tmp, [("Ljava/lang/Runtime;", "exec")])
            result = scan_path(str(apk))
        self.assertIn("AH090", {f.rule_id for f in result.findings})


if __name__ == "__main__":
    unittest.main()
