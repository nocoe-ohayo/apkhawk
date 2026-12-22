"""APKHawk — a small, dependency-free APK/IPA security scanner."""

from .models import Finding, Manifest, ScanResult
from .scanner import scan_path

__version__ = "0.29.0"
__all__ = ["Finding", "Manifest", "ScanResult", "scan_path", "__version__"]
