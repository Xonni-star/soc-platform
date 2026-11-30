#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 SBOM from installed distributions.

The script intentionally uses only the Python standard library. It reads the
installed distributions via ``importlib.metadata.distributions()`` and does not
contact the network. The generated JSON contains no local file system paths and
no environment-specific secrets: only package names, versions, PURLs and
declared license identifiers/names.

Usage:
    python tools/generate_sbom.py [--output docs/P34_SBOM.json]

The default output path is resolved relative to the repository root (the
parent directory of ``tools/``), independent of the current working directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from importlib.metadata import distributions
from pathlib import Path
from typing import Iterable, NamedTuple
from urllib.parse import quote

SPEC_VERSION = "1.5"
TOOL_NAME = "generate_sbom.py"
TOOL_VERSION = "1.0.0"
PROJECT_NAME = "soc-platform-p34"

# Only exact SPDX identifiers are emitted as ``id``; everything else is
# emitted as a free-form ``name``. This avoids inventing SPDX identifiers.
SPDX_IDS = {
    "apache-2.0", "bsd-2-clause", "bsd-3-clause", "cc0-1.0", "epl-1.0",
    "epl-2.0", "gpl-2.0", "gpl-2.0-only", "gpl-2.0-or-later",
    "gpl-3.0", "gpl-3.0-only", "gpl-3.0-or-later", "isc", "lgpl-2.1",
    "lgpl-2.1-only", "lgpl-2.1-or-later", "lgpl-3.0", "lgpl-3.0-only",
    "lgpl-3.0-or-later", "mit", "mpl-2.0", "unlicense", "wtfpl", "zlib",
}

# Common classifier suffix -> SPDX id. These are literal license names from
# PyPI classifiers, not an interpretation of license text.
CLASSIFIER_SPDX = {
    "apache software license": "Apache-2.0",
    "bsd license": "BSD-3-Clause",
    "gnu general public license v2": "GPL-2.0-only",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later",
    "gnu general public license v3": "GPL-3.0-only",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "gnu lesser general public license v2.1": "LGPL-2.1-only",
    "gnu lesser general public license v2.1 or later (lgplv2.1+)": "LGPL-2.1-or-later",
    "gnu lesser general public license v3": "LGPL-3.0-only",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    "isc license (iscl)": "ISC",
    "mit license": "MIT",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "the unlicense (unlicense)": "Unlicense",
    "zlib license": "Zlib",
}

DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "P34_SBOM.json"


class LicenseInfo(NamedTuple):
    """Declared license information as found in distribution metadata."""

    spdx_id: str | None
    name: str | None
    source: str  # "Metadata-License", "Classifier" or "unknown/not declared"


def _shorten(text: str, limit: int = 200) -> str:
    """Collapse whitespace and truncate long metadata values."""
    value = " ".join(text.split())
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _as_license_choice(value: str) -> tuple[str | None, str | None]:
    """Return (spdx_id, name) for a declared license string."""
    cleaned = _shorten(value)
    if not cleaned:
        return None, None
    if cleaned.lower() in SPDX_IDS:
        # Preserve canonical SPDX casing.
        canonical = next(item for item in SPDX_IDS if item == cleaned.lower())
        aliases = {
            "apache-2.0": "Apache-2.0", "bsd-2-clause": "BSD-2-Clause",
            "bsd-3-clause": "BSD-3-Clause", "cc0-1.0": "CC0-1.0",
            "epl-1.0": "EPL-1.0", "epl-2.0": "EPL-2.0",
            "gpl-2.0": "GPL-2.0", "gpl-2.0-only": "GPL-2.0-only",
            "gpl-2.0-or-later": "GPL-2.0-or-later", "gpl-3.0": "GPL-3.0",
            "gpl-3.0-only": "GPL-3.0-only", "gpl-3.0-or-later": "GPL-3.0-or-later",
            "isc": "ISC", "lgpl-2.1": "LGPL-2.1",
            "lgpl-2.1-only": "LGPL-2.1-only", "lgpl-2.1-or-later": "LGPL-2.1-or-later",
            "lgpl-3.0": "LGPL-3.0", "lgpl-3.0-only": "LGPL-3.0-only",
            "lgpl-3.0-or-later": "LGPL-3.0-or-later", "mit": "MIT",
            "mpl-2.0": "MPL-2.0", "unlicense": "Unlicense",
            "wtfpl": "WTFPL", "zlib": "Zlib",
        }
        return aliases.get(canonical, cleaned), None
    return None, cleaned


def extract_license(dist) -> LicenseInfo:
    """Extract declared license data from one installed distribution."""
    raw_license = dist.metadata.get("License") or ""
    choice = _as_license_choice(raw_license)
    if choice[0] or choice[1]:
        return LicenseInfo(choice[0], choice[1], "Metadata-License")

    classifiers = dist.metadata.get_all("Classifier") or []
    for classifier in classifiers:
        if not classifier.startswith("License ::"):
            continue
        declared = classifier.split("::")[-1].strip()
        spdx = CLASSIFIER_SPDX.get(declared.lower())
        if spdx:
            return LicenseInfo(spdx, None, "Classifier")
        return LicenseInfo(None, _shorten(declared), "Classifier")

    return LicenseInfo(None, None, "unknown/not declared")


def _canonicalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _purl(name: str, version: str) -> str:
    return (
        "pkg:pypi/"
        + quote(_canonicalize(name), safe="-_.~")
        + "@"
        + quote(version, safe=".-_+~")
    )


def _cyclonedx_license(info: LicenseInfo) -> dict | None:
    if info.spdx_id:
        return {"license": {"id": info.spdx_id}}
    if info.name:
        return {"license": {"name": info.name}}
    return None


def build_component(dist) -> dict | None:
    """Build a CycloneDX component for one installed distribution."""
    name = (dist.metadata.get("Name") or "").strip()
    version = (dist.version or "").strip()
    if not name or not version:
        return None

    purl = _purl(name, version)
    component = {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "version": version,
        "purl": purl,
    }
    licenses = _cyclonedx_license(extract_license(dist))
    if licenses is not None:
        component["licenses"] = [licenses]
    return component


def build_bom(dists: Iterable) -> dict:
    """Build the CycloneDX 1.5 document from installed distributions."""
    seen: set[tuple[str, str]] = set()
    components: list[dict] = []
    for dist in dists:
        component = build_component(dist)
        if component is None:
            continue
        identity = (component["name"].lower(), component["version"])
        if identity in seen:
            continue
        seen.add(identity)
        components.append(component)

    components.sort(key=lambda c: (c["name"].lower(), c["version"]))

    # Deterministic UUIDv5 derived from the exact component set. Re-running
    # against the same environment produces byte-identical output.
    fingerprint = hashlib.sha256(
        "\n".join(c["bom-ref"] for c in components).encode("utf-8")
    ).hexdigest()
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"urn:soc-platform-p34:{fingerprint}")

    # No invented version for the project itself: CycloneDX allows a component
    # without a version, and no reliable project version is declared in the repo.
    project_purl = f"pkg:generic/{PROJECT_NAME}"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": project_purl,
                "name": PROJECT_NAME,
                "purl": project_purl,
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                    }
                ]
            },
        },
        "components": components,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="output JSON path (default: docs/P34_SBOM.json in the repository)",
    )
    args = parser.parse_args(argv)

    bom = build_bom(distributions())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(bom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        f"Wrote {len(bom['components'])} components to {args.output.name} "
        f"(CycloneDX {bom['specVersion']}, {bom['serialNumber']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
