"""Download the sources in policy/sources.yaml into one snapshot file.

This is the only code that reads the internet for content, and no model is
involved. The ATT&CK list is downloaded with the same function. Everything it returns is untrusted text.
"""

import json
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from xml.parsers import expat

import yaml

MAX_BYTES = 20_000_000
MAX_TEXT = 2000  # characters kept per item
TIMEOUT = 30
STAMP = "%Y-%m-%dT%H:%M:%SZ"
ZONES = {"CET": "+0100", "CEST": "+0200", "BST": "+0100"}  # names the standard parser does not know


class FeedError(Exception):
    pass


class HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise FeedError("redirected away from https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, limit=MAX_BYTES):
    if not url.startswith("https://"):
        raise FeedError("the URL must use https")
    request = urllib.request.Request(url, headers={"User-Agent": "feed-reader/1.0"})
    with urllib.request.build_opener(HttpsOnly).open(request, timeout=TIMEOUT) as response:
        return read_capped(response, limit)


def read_capped(response, limit=MAX_BYTES):
    data = response.read(limit + 1)
    if len(data) > limit:
        raise FeedError(f"larger than {limit} bytes")
    return data


class TextOnly(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts, self.hidden = [], 0

    def handle_starttag(self, tag, attrs):
        self.hidden += tag in ("script", "style")
        self.parts.append(" ")

    def handle_endtag(self, tag):
        self.hidden = max(0, self.hidden - (tag in ("script", "style")))
        self.parts.append(" ")

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def clean(text):
    parser = TextOnly()
    parser.feed(text or "")
    parser.close()
    return " ".join("".join(parser.parts).split())


def trim(text):
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT].rstrip() + " [cut short]"


def safe_url(text):
    text = (text or "").strip()
    return text if re.fullmatch(r"https?://[^\s<>]+", text) else None


def when(text):
    """A feed date as UTC, or None if it cannot be read."""
    text = (text or "").strip()
    for name, offset in ZONES.items():
        text = re.sub(rf"\b{name}$", offset, text)
    try:
        date = parsedate_to_datetime(text)
        date = date if date.tzinfo else date.replace(tzinfo=timezone.utc)
        return date.astimezone(timezone.utc).strftime(STAMP)
    except (ValueError, TypeError, IndexError, OverflowError):
        return None


def parse_kev(data):
    for v in json.loads(data)["vulnerabilities"]:
        ransomware = v.get("knownRansomwareCampaignUse") or "Unknown"
        yield {
            "key": v["cveID"], "title": f"{clean(v['vulnerabilityName'])} ({v['cveID']})",
            "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
            "published": datetime.strptime(v["dateAdded"], "%Y-%m-%d").strftime(STAMP),
            "text": trim(f"{clean(v['shortDescription'])} Known ransomware campaign use: {clean(ransomware)}."),
            "kev": {"cve": v["cveID"], "vendor": v["vendorProject"], "product": v["product"]}}


def refuse_doctype(data):
    """A DOCTYPE can define entities that expand until memory runs out. Feeds do not need one."""
    def stop(*_):
        raise FeedError("the XML has a DOCTYPE")
    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = stop
    parser.Parse(data, True)


def parse_rss(data):
    refuse_doctype(data)
    for item in ET.fromstring(data).iter("item"):
        link = safe_url(item.findtext("link"))
        key = (item.findtext("guid") or link or "").strip()
        title = clean(item.findtext("title"))
        if not key or not title:
            continue
        body = item.findtext("{http://purl.org/rss/1.0/modules/content/}encoded") or item.findtext("description")
        yield {"key": key, "title": title, "url": link, "published": when(item.findtext("pubDate")),
               "text": trim(clean(body)), "kev": None}


PARSERS = {"kev": parse_kev, "rss": parse_rss}


def load_sources(path):
    sources = yaml.safe_load(Path(path).read_text())
    for s in sources:
        if s["format"] not in PARSERS:
            raise ValueError(f"source {s['id']}: unknown format {s['format']}")
    if len({s["id"] for s in sources}) != len(sources):
        raise ValueError("each source needs its own id")
    return [s for s in sources if s["enabled"]]


def snapshot(sources, get=download, now=None):
    """Read every source. One that fails is recorded and does not stop the rest."""
    now = now or datetime.now(timezone.utc)
    items, errors = {}, []
    for source in sources:
        try:
            found = {f"{source['id']}:{i['key']}": i for i in PARSERS[source["format"]](get(source["url"]))}
            if not found:
                raise FeedError("no items found")
        except (FeedError, OSError, ValueError, KeyError, TypeError, AttributeError, ET.ParseError, expat.ExpatError) as error:
            errors.append({"source_id": source["id"], "reason": " ".join(f"{type(error).__name__}: {error}".split())[:300]})
            continue
        for key, item in found.items():
            items[key] = {**item, "key": key, **{"source_id": source["id"], "reliability": source["reliability"], "tlp": source["tlp"]}}
    return {"case_id": f"daily-{now:%Y%m%d-%H%M%S}", "title": f"Daily collection, {now:%Y-%m-%d}",
            "as_of": now.strftime(STAMP), "synthetic": False, "source_errors": errors, "items": list(items.values())}
