"""Find indicators in text with patterns, so that none can be invented.

Reports often write indicators in a safe form such as hxxp://bad[.]example.
Both forms are found, and the safe form is always used for display.
"""

import ipaddress
import re

DOT = r"(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\.)"
AT = r"(?:@|\[@\]|\[at\]|\(at\))"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = rf"{LABEL}(?:{DOT}{LABEL})*{DOT}[a-z]{{2,24}}"
URL_PART = r"(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[:\]|[^\s<>\"'`()\[\]{}|\\])+"
PATTERNS = [  # in order: text used by one is not offered to the next
    ("url", rf"\b(?:https?|hxxps?|ftp|fxp)(?::|\[:\])(?://){URL_PART}"),
    ("url", rf"\b(?:https?|hxxps?|ftp|fxp)\[://\]{URL_PART}"),
    ("email", rf"\b[a-z0-9._%+-]+{AT}{DOMAIN}\b"),
    ("sha256", r"\b[a-f0-9]{64}\b"),
    ("sha1", r"\b[a-f0-9]{40}\b"),
    ("md5", r"\b[a-f0-9]{32}\b"),
    ("ipv4", rf"(?<![\w.])\d{{1,3}}(?:{DOT}\d{{1,3}}){{3}}(?![\w]|\.\d)"),
    ("ipv6", r"(?<![\w:.])(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{0,4}(?![\w:])"),
    ("domain", rf"(?<![\w@/\\.-]){DOMAIN}(?![\w@\\-]|\.\w)"),
]
# Endings that nearly always mean a file or code, not a domain, unless defanged.
FILES = set("""7z apk asp aspx bak bat bin c cab cfg class cmd conf cpp cs css csv dat db dll dmg doc docm docx dylib elf eml exe gif go
gz hta htm html ico img inf ini iso jar java jpeg jpg js json jsp jspx key lnk log lua md msi msix ocx one pdb pdf php pif pl plist png
ppt pptx ps1 psd1 psm1 pub py rar rb reg rs rtf scr service sh sln so sql svg swift sys tar tmp ts txt vb vba vbe vbs war wsf xls
xlsm xlsx xml yaml yml zip""".split())
PRODUCTS = {"asp.net", "ado.net", "vb.net"}  # product names shaped like domains
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def refang(text):
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", text, flags=re.I)
    text = re.sub(r"\[@\]|\[at\]|\(at\)", "@", text, flags=re.I)
    text = text.replace("[://]", "://").replace("[:]", ":")
    return re.sub(r"^(?:hxxp|fxp)", lambda m: "http" if m[0].lower() == "hxxp" else "ftp", text, flags=re.I)


def defang(value):
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    value = re.sub(r"^ftp", "fxp", value, flags=re.I)
    return value.replace("@", "[@]").replace("://", "[://]").replace(".", "[.]")


def _accept(kind, written, value, before):
    """Weed out look-alikes. A defanged form is always meant as an indicator."""
    marked = written != value
    if kind in ("ipv4", "ipv6"):
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
        if kind == "ipv6":
            return value.count(":") >= 3 and any(c != ":" for c in value)
        return marked or not re.search(r"(?:\bversions?|\bbuild|\brelease|\bv)\.?\s*$", before, re.I)
    if kind == "domain" and not marked:
        one_case = written in (written.lower(), written.upper())   # System.Net.WebClient is code
        return one_case and value.lower() not in PRODUCTS and value.rsplit(".", 1)[1].lower() not in FILES
    return True


def _scan(text):
    """Yield (start, end, kind, written, value) for every indicator."""
    used = [False] * len(text)
    for kind, pattern in PATTERNS:
        for match in re.finditer(pattern, text, re.I):
            start, written = match.start(), match[0]
            if kind == "url":
                written = written.rstrip(".,;:!?*")
            end = start + len(written)
            value = refang(written)
            if any(used[start:end]) or not _accept(kind, written, value, text[max(0, start - 12):start]):
                continue
            used[start:end] = [True] * (end - start)
            if kind == "url":
                scheme, rest = value.split("://", 1)
                host, slash, path = rest.partition("/")
                value = f"{scheme.lower()}://{host.lower()}{slash}{path}"
            else:
                value = value.lower()
            yield start, end, kind, written, value


def find(text):
    """Every distinct indicator, in order of appearance, with a little context."""
    found = {}
    for start, end, kind, written, value in sorted(_scan(text)):
        entry = found.setdefault((kind, value), {"type": kind, "value": value, "times_seen": 0,
                                                 "context": " ".join(text[max(0, start - 80):end + 80].split())})
        entry["times_seen"] += 1
    return [{"indicator_id": f"X{n}", **entry} for n, entry in enumerate(found.values(), 1)]


def defang_text(text):
    out, last = [], 0
    for start, end, _, _, value in sorted(_scan(text)):
        out += [text[last:start], defang(value)]
        last = end
    return "".join(out) + text[last:]


def stated(text):
    """CVE and technique IDs the text spells out."""
    return {"cves": sorted({c.upper() for c in CVE.findall(text)}), "techniques": sorted(set(TECHNIQUE.findall(text)))}


def _within(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def protected(kind, value, policy, synthetic=False):
    """Why this may never be called malicious, or None."""
    host = value
    if kind == "url":
        host = re.sub(r"^\w+://(?:[^/@]*@)?", "", value)
        host = re.sub(r":\d*$", "", re.split(r"[/?#]", host)[0]).rstrip(".")
    elif kind == "email":
        host = value.rsplit("@", 1)[1]
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        documentation = str(address).startswith(("192.0.2.", "198.51.100.", "203.0.113."))
        if not address.is_global and not (synthetic and documentation):
            return "a private or reserved address"
        return None
    except ValueError:
        pass
    if _within(host, policy["ours"]):
        return "one of our own domains"
    bare = kind == "domain" or (kind == "url" and re.fullmatch(r"\w+://[^/?#]+/?", value))
    if bare and _within(host, policy["shared"]):
        return "a shared service many organizations rely on"
    return None
