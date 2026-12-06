#!/usr/bin/env python3
"""Generate THIRD-PARTY-LICENSES.md from cargo-about JSON output.

The report contains:
  - one row per crate in the locked dependency graph, with its declared license;
  - the full text of every license encountered, deduplicated by SPDX id.

Run from the repository root:

    python3 scripts/generate-third-party-licenses.py

Requires the cargo-about CLI:

    cargo install --locked --features cli cargo-about
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THIRD-PARTY-LICENSES.md"

# Some crates ship a combined license file that covers code from multiple
# upstream projects. cargo-about records their SPDX expression but may only
# match one component of the text. These files are appended verbatim.
SUPPLEMENTAL_LICENSE_FILES = {
    "aws-lc-sys": "LICENSE",
}


def main() -> int:
    result = subprocess.run(
        ["cargo", "about", "generate", "--locked", "--format", "json"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        return result.returncode

    data = json.loads(result.stdout)
    overview = data.get("overview", [])
    licenses = data.get("licenses", [])
    crates = data.get("crates", [])

    lines: list[str] = [
        "# Third-Party Licenses",
        "",
        "`credentials-refresh` is licensed under Apache-2.0 (see `LICENSE`).",
        "",
        "This document lists the third-party software components that may be",
        "incorporated into the broker, whether distributed as source or as the",
        "compiled binary. It is generated from the locked Cargo dependency graph.",
        "",
        "To regenerate:",
        "",
        "```bash",
        "cargo install --locked --features cli cargo-about",
        "python3 scripts/generate-third-party-licenses.py",
        "```",
        "",
        "## License summary",
        "",
        "| SPDX license | Name | Component count |",
        "|---|---|---:|",
    ]
    for item in overview:
        lines.append(f"| `{item['id']}` | {item['name']} | {item['count']} |")

    lines.extend(
        [
            "",
            "## Components",
            "",
            "Each crate is listed with the license expression declared in its manifest.",
            "",
            "| Component | Version | Declared license |",
            "|---|---|---|",
        ]
    )
    for entry in sorted(
        crates,
        key=lambda c: (c["package"]["name"].lower(), c["package"]["version"]),
    ):
        pkg = entry["package"]
        license_expr = " ".join((pkg.get("license") or "See license file").split())
        license_expr = license_expr.replace("|", "\\|")
        lines.append(f"| {pkg['name']} | {pkg['version']} | `{license_expr}` |")

    lines.extend(["", "## License texts", ""])
    seen_texts: set[str] = set()
    for license_info in licenses:
        license_id = license_info["id"]
        text = license_info.get("text", "").strip()
        if not text or text in seen_texts:
            continue
        seen_texts.add(text)
        lines.extend(
            [
                f"### `{license_id}`",
                "",
                "```text",
                text,
                "```",
                "",
            ]
        )

    lines.extend(
        [
            "",
            "## Supplemental license files",
            "",
            "The following combined license files are reproduced verbatim because",
            "they contain notices for multiple upstream projects.",
            "",
        ]
    )
    for entry in crates:
        pkg = entry["package"]
        relative = SUPPLEMENTAL_LICENSE_FILES.get(pkg["name"])
        if not relative:
            continue
        manifest = Path(pkg["manifest_path"])
        license_path = manifest.parent / relative
        text = license_path.read_text(errors="replace").strip()
        lines.extend(
            [
                f"### {pkg['name']} {pkg['version']} — `{relative}`",
                "",
                "```text",
                text,
                "```",
                "",
            ]
        )

    OUTPUT.write_text("\n".join(lines).rstrip() + "\n")
    print(
        f"Wrote {OUTPUT.relative_to(ROOT)}: "
        f"{len(crates)} components, {len(seen_texts)} license texts"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())