"""ShipSafe — pre-publish security scanner.

Catch sourcemaps, credentials, feature flags, and supply chain risks
before they ship to npm/pip registries.
"""

from shipsafe.scanner import Scanner, ScanResult, Finding
from shipsafe.advisory import AdvisoryFeed, Advisory

__all__ = ["Scanner", "ScanResult", "Finding", "AdvisoryFeed", "Advisory"]
