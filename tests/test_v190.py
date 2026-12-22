"""0.19.0: dex collection shapes declarations don't show.

Tracking ids AH095 walked past (AH152: ad id / app-set id low,
MediaDrm property medium because the property name is invisible,
ANDROID_ID only on Settings.Secure), audio/camera capture
actually starting (AH153), installed-package enumeration
(AH154), wifi/bluetooth scan as location-by-another-name
(AH155). Same name on an unrelated owner stays quiet.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from apkhawk.dex import dex_findings, parse_dex  # noqa: E402
from dex_builder import build_dex  # noqa: E402


def by_rule(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def dex_rules(**kw):
    return dex_findings({"classes.dex": parse_dex(build_dex(**kw))})


AD = "Lcom/google/android/gms/ads/identifier/AdvertisingIdClient;"
APPSET = "Lcom/google/android/gms/appset/AppSetIdClient;"
DRM = "Landroid/media/MediaDrm;"
SECURE = "Landroid/provider/Settings$Secure;"
PM = "Landroid/content/pm/PackageManager;"
WIFI = "Landroid/net/wifi/WifiManager;"


class TrackingIdTest(unittest.TestCase):
    def test_ad_id_low(self):
        hits = by_rule(dex_rules(
            methods=[(AD, "getAdvertisingIdInfo")]), "AH152")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_appset_id_low(self):
        hits = by_rule(dex_rules(
            methods=[(APPSET, "getAppSetIdInfo")]), "AH152")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_mediadrm_property_medium(self):
        hits = by_rule(dex_rules(
            methods=[(DRM, "getPropertyByteArray")]), "AH152")
        self.assertEqual([h.severity for h in hits], ["medium"])
        self.assertIn("deviceUniqueId", hits[0].detail)

    def test_android_id_constant_low(self):
        hits = by_rule(dex_rules(
            fields=[(SECURE, "ANDROID_ID")]), "AH152")
        self.assertEqual([h.severity for h in hits], ["low"])
        self.assertIn("Settings.Secure.ANDROID_ID",
                      hits[0].evidence)

    def test_android_id_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(
            fields=[("Lcom/example/Constants;", "ANDROID_ID")]),
            "AH152"), [])

    def test_same_name_other_owner_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            ("Lcom/example/Ads;", "getAdvertisingIdInfo"),
            ("Lcom/example/Drm;", "getPropertyByteArray")]),
            "AH152"), [])


class CaptureTest(unittest.TestCase):
    def test_audio_record_start_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/media/AudioRecord;", "startRecording")]),
            "AH153")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_media_recorder_start_medium(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/media/MediaRecorder;", "start")]), "AH153")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_set_audio_source_and_camera_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/media/MediaRecorder;", "setAudioSource"),
            ("Landroid/hardware/camera2/CameraManager;",
             "openCamera")]), "AH153")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_old_camera_open_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/hardware/Camera;", "open")]), "AH153")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_other_start_open_quiet(self):
        # ProcessBuilder.start is AH090's story, not capture;
        # a random open() is nobody's.
        findings = dex_rules(methods=[
            ("Ljava/lang/ProcessBuilder;", "start"),
            ("Lcom/example/Door;", "open"),
            ("Lcom/example/Recorder;", "startRecording")])
        self.assertEqual(by_rule(findings, "AH153"), [])


class PackageEnumTest(unittest.TestCase):
    def test_installed_packages_medium(self):
        hits = by_rule(dex_rules(methods=[
            (PM, "getInstalledPackages")]), "AH154")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_installed_applications_medium(self):
        hits = by_rule(dex_rules(methods=[
            (PM, "getInstalledApplications")]), "AH154")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_intent_query_low(self):
        hits = by_rule(dex_rules(methods=[
            (PM, "queryIntentActivities")]), "AH154")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_single_package_info_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (PM, "getPackageInfo"),
            ("Lcom/example/Pm;", "getInstalledPackages")]),
            "AH154"), [])


class ScanTest(unittest.TestCase):
    def test_wifi_scan_results_medium(self):
        hits = by_rule(dex_rules(
            methods=[(WIFI, "getScanResults")]), "AH155")
        self.assertEqual([h.severity for h in hits], ["medium"])

    def test_connection_info_and_bssid_low(self):
        hits = by_rule(dex_rules(methods=[
            (WIFI, "getConnectionInfo"),
            ("Landroid/net/wifi/WifiInfo;", "getBSSID")]),
            "AH155")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_ble_scan_and_discovery_low(self):
        hits = by_rule(dex_rules(methods=[
            ("Landroid/bluetooth/le/BluetoothLeScanner;",
             "startScan"),
            ("Landroid/bluetooth/BluetoothAdapter;",
             "startDiscovery")]), "AH155")
        self.assertEqual([h.severity for h in hits], ["low"])

    def test_scan_plumbing_quiet(self):
        self.assertEqual(by_rule(dex_rules(methods=[
            (WIFI, "isWifiEnabled"),
            ("Lcom/example/Scanner;", "getScanResults"),
            ("Lcom/example/Scanner;", "startScan")]), "AH155"), [])


if __name__ == "__main__":
    unittest.main()
