# MAC → manufacturer (OUI) data

`oui.json` is a bundled copy of the IEEE Registration Authority's
MA-L (OUI) assignment list: 24-bit prefix → organisation name.

- **Source:** https://standards-oui.ieee.org/oui/oui.txt
  (IEEE Registration Authority, OUI/MA-L assignments).
- **Generated:** 2026-11-29 from that URL, by `scripts/update_oui.py`
  (40,562 prefixes, ~1.4 MB). The `generated_at` field inside
  `oui.json` records the exact build date.
- **Licence / attribution:** the IEEE publishes the OUI list for
  public use in identifying the manufacturer of a MAC address;
  MosNIC ships a copy so lookups work fully offline and never slow
  a scan down. The data is attributed to the IEEE Registration
  Authority wherever the vendor is shown in prose (see
  `docs/API.md`); no IEEE endorsement is implied. If IEEE changes
  its terms, remove this file and the lookup degrades to "Unknown".
- **Refresh:** `python3 scripts/update_oui.py --download`
  (re-downloads oui.txt and rewrites `oui.json`), then redeploy.
  A stale file is harmless — new prefixes simply show "Unknown"
  until the next refresh.
- **Scope:** MA-L (24-bit) assignments only. MA-M / MA-S (28-/36-bit)
  prefixes are not in this file and show "Unknown". Locally
  administered MACs (second hex digit 2/6/A/E) have no IEEE
  assignment and also show "Unknown".
- **Online fallback:** `backend/app/services/oui.py` has an optional,
  env-gated (`OUI_ONLINE_FALLBACK=1`) lookup against
  https://api.macvendors.com with a 2 s timeout and an in-memory
  cache. It is OFF by default and is **never** called during a scan —
  only the one-off backfill endpoint may use it. A failed or slow
  online lookup returns `None`, never an error.
