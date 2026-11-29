#!/usr/bin/env python3
"""Generate the bundled IEEE OUI (MA-L) lookup file.

Reads the IEEE Registration Authority OUI list (oui.txt) and writes a
compact JSON map of 24-bit prefixes -> organisation name to
``backend/app/data/oui.json`` (next to this script's project root).

Usage:
    python3 scripts/update_oui.py [oui.txt] [--out backend/app/data/oui.json]
    python3 scripts/update_oui.py --download   # fetch oui.txt first

The IEEE OUI list is published at https://standards-oui.ieee.org/oui/oui.txt
(see backend/app/data/OUI_README.md for source / licence / attribution).
Only "(base 16)" MA-L assignments are kept; the file is ~1.5 MB for
~35k prefixes. Re-run whenever the bundled data looks stale — the
lookup keeps working offline with whatever file is shipped; a missing
or stale file degrades to "Unknown", never to a scan failure.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "backend" / "app" / "data" / "oui.json"
OUI_URL = "https://standards-oui.ieee.org/oui/oui.txt"

# "286FB9     (base 16)\t\tNokia Shanghai Bell Co., Ltd."
_LINE_RE = re.compile(r"^([0-9A-F]{6})\s+\(base 16\)\s+(.+?)\s*$")


def parse_oui_text(text: str) -> dict[str, str]:
    vendors: dict[str, str] = {}
    for line in text.splitlines():
        m = _LINE_RE.match(line)
        if m:
            vendors[m.group(1)] = m.group(2)
    return vendors


def main() -> int:
    ap = argparse.ArgumentParser(description="Build backend/app/data/oui.json from the IEEE OUI list.")
    ap.add_argument("oui_txt", nargs="?", default=None, help="Path to oui.txt (default: download)")
    ap.add_argument("--download", action="store_true", help="Download oui.txt from IEEE first")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="Output JSON path")
    args = ap.parse_args()

    if args.download or args.oui_txt is None:
        print(f"Downloading {OUI_URL} ...")
        # IEEE rejects the default urllib User-Agent (HTTP 418) —
        # identify as a browser or the download is refused.
        req = urllib.request.Request(
            OUI_URL,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) "
                                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                                  "Chrome/120.0 Safari/537.36"})
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode("utf-8", errors="replace")
    else:
        text = Path(args.oui_txt).read_text(encoding="utf-8", errors="replace")

    vendors = parse_oui_text(text)
    if len(vendors) < 10000:
        print(f"ERROR: only {len(vendors)} prefixes parsed — the source format may have changed; refusing to write.",
              file=sys.stderr)
        return 1
    payload = {
        "source": OUI_URL,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "assignment": "MA-L (24-bit OUI)",
        "count": len(vendors),
        "vendors": vendors,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    print(f"Wrote {out} — {len(vendors)} MA-L prefixes ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
