#!/usr/bin/env python3
"""Build the terramike.com inscriptions feed from the curated registry.

Reads feed/registry.json (entries are created by hand from inscription
receipts — this tool never scans a ledger) and emits, next to it:

  feed/feed.xml          RSS 2.0 with an `inscribe:` namespace carrying the
                         machine fields an agent needs to rebuild each file
  feed/inscriptions.json the same data as clean JSON (the agent-native twin)

Each entry carries everything needed to rebuild the file with no other
source: network, account, filename, size_bytes, sha256 (content),
manifest_sha256, inscription_id ("<sha256>:<manifest_sha256>"),
total_chunks, first_tx / last_tx when known, inscribed_on, description.

Rebuild recipe (also stated on https://terramike.com/inscribe/): scan the
account's account_tx history, filter AccountSet transactions carrying M1
memos for the inscription, strip the 61-byte XMDL headers, concatenate
chunks 1..N-1 (chunk 0 is the JSON manifest), verify SHA-256.

Usage: python3 tools/build_feed.py [--registry PATH] [--out-dir DIR]
Deterministic: output depends only on the registry (dates are pinned to
12:00 UTC on the inscribed_on date), so re-runs produce identical bytes
until the registry changes.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from xml.sax.saxutils import escape

INSCRIBE_NS = "https://terramike.com/inscribe/ns/1.0"
FIELDS = [
    "network", "account", "filename", "size_bytes", "sha256",
    "manifest_sha256", "inscription_id", "total_chunks",
    "first_tx", "last_tx", "inscribed_on", "description",
]
REQUIRED = [f for f in FIELDS if f not in ("first_tx", "last_tx")]


def pubdate(inscribed_on: str) -> str:
    dt = datetime.strptime(inscribed_on, "%Y-%m-%d").replace(
        hour=12, minute=0, second=0, tzinfo=timezone.utc)
    return format_datetime(dt)


def validate(entries):
    errors = []
    for i, e in enumerate(entries):
        for f in REQUIRED:
            if f not in e or e[f] in (None, ""):
                errors.append(f"entry {i} ({e.get('filename', '?')}): "
                              f"missing required field {f}")
        want = f"{e.get('sha256')}:{e.get('manifest_sha256')}"
        if e.get("inscription_id") != want:
            errors.append(f"entry {i} ({e.get('filename', '?')}): "
                          f"inscription_id != sha256:manifest_sha256")
    return errors


def item_xml(e) -> str:
    lines = ["    <item>"]
    lines.append(f"      <title>{escape(e['filename'])}</title>")
    lines.append(f"      <link>{escape(e['feed_link'])}</link>")
    lines.append(f'      <guid isPermaLink="false">'
                 f"{escape(e['inscription_id'])}</guid>")
    lines.append(f"      <pubDate>{pubdate(e['inscribed_on'])}</pubDate>")
    lines.append(f"      <description>{escape(e['description'])}"
                 f"</description>")
    for f in FIELDS:
        if f in e and e[f] is not None:
            lines.append(f"      <inscribe:{f}>{escape(str(e[f]))}"
                         f"</inscribe:{f}>")
    lines.append("    </item>")
    return "\n".join(lines)


def build_rss(feed, entries) -> str:
    items = "\n".join(item_xml(e) for e in entries)
    latest = max(pubdate(e["inscribed_on"]) for e in entries)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:inscribe="{INSCRIBE_NS}">
  <channel>
    <title>{escape(feed['title'])}</title>
    <link>{escape(feed['link'])}</link>
    <description>{escape(feed['description'])}</description>
    <language>{escape(feed.get('language', 'en-us'))}</language>
    <generator>{escape(feed.get('generator', 'xrpl-inscribe build_feed.py'))}</generator>
    <lastBuildDate>{latest}</lastBuildDate>
{items}
  </channel>
</rss>
"""


def build_json(feed, entries) -> str:
    doc = {
        "feed": {
            "title": feed["title"],
            "link": feed["link"],
            "description": feed["description"],
            "format": "inscriptions/1",
            "rebuild": (
                "Scan the account's account_tx history on the entry's "
                "network, filter AccountSet transactions carrying M1 "
                "memos for the inscription, strip the 61-byte XMDL "
                "headers, concatenate chunks 1..N-1 (chunk 0 is the JSON "
                "manifest), and verify the SHA-256 of the result "
                "against sha256."
            ),
        },
        "inscriptions": [
            {f: e[f] for f in FIELDS if f in e and e[f] is not None}
            for e in entries
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    here = Path(__file__).resolve().parent.parent / "feed"
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--registry", default=str(here / "registry.json"))
    ap.add_argument("--out-dir", default=str(here))
    args = ap.parse_args()

    registry = json.loads(Path(args.registry).read_text())
    feed = registry["feed"]
    entries = registry["inscriptions"]
    errors = validate(entries)
    if errors:
        for err in errors:
            print(f"registry error: {err}", file=sys.stderr)
        return 1

    # Newest first; registry order breaks ties.
    entries = sorted(entries, key=lambda e: e["inscribed_on"],
                     reverse=True)
    for e in entries:
        e["feed_link"] = feed["link"]

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "feed.xml").write_text(build_rss(feed, entries))
    (out / "inscriptions.json").write_text(build_json(feed, entries))
    by_net = {}
    for e in entries:
        by_net[e["network"]] = by_net.get(e["network"], 0) + 1
    print(f"wrote {out / 'feed.xml'} and {out / 'inscriptions.json'}: "
          f"{len(entries)} inscriptions "
          f"({', '.join(f'{k}={v}' for k, v in sorted(by_net.items()))})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
