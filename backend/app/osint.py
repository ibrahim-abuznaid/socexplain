"""
Indicator detection + curated OSINT direct links.

Given a string (an IP, domain, hash, CVE, or MITRE technique), this module:
  1. detects the indicator type, and
  2. returns a curated list of well-known OSINT sources where the analyst can
     pivot in one click — no scraping required, no API keys, always works.

Each link is `{name, url, description, requires_account?}`. The frontend renders
them as chips next to the indicator.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import quote_plus

# ---------------------------------------------------------------------------
# Type detection
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$"
)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
_MD5_RE = re.compile(r"^[A-Fa-f0-9]{32}$")
_SHA1_RE = re.compile(r"^[A-Fa-f0-9]{40}$")
_SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def detect_indicator_type(indicator: str) -> str:
    """
    Classify the indicator into one of:
        ip, ipv6, domain, url, email,
        sha256, sha1, md5,
        cve, mitre, unknown
    """
    s = (indicator or "").strip()
    if not s:
        return "unknown"

    if _URL_RE.match(s):
        return "url"

    if _EMAIL_RE.match(s):
        return "email"

    try:
        addr = ipaddress.ip_address(s)
        return "ipv6" if isinstance(addr, ipaddress.IPv6Address) else "ip"
    except ValueError:
        pass

    if _CVE_RE.match(s):
        return "cve"
    if _MITRE_RE.match(s):
        return "mitre"

    if _SHA256_RE.match(s):
        return "sha256"
    if _SHA1_RE.match(s):
        return "sha1"
    if _MD5_RE.match(s):
        return "md5"

    if _DOMAIN_RE.match(s):
        return "domain"

    return "unknown"


# ---------------------------------------------------------------------------
# Curated link builders per indicator type
# ---------------------------------------------------------------------------

def _ip_links(ip: str) -> list[dict[str, Any]]:
    enc = quote_plus(ip)
    return [
        {
            "name": "VirusTotal",
            "url": f"https://www.virustotal.com/gui/ip-address/{enc}",
            "description": "Reputation across ~70 AV/IDS engines and passive DNS.",
        },
        {
            "name": "AbuseIPDB",
            "url": f"https://www.abuseipdb.com/check/{enc}",
            "description": "Community abuse reports + confidence score.",
        },
        {
            "name": "Shodan",
            "url": f"https://www.shodan.io/host/{enc}",
            "description": "Open ports, banners, fingerprints.",
            "requires_account": True,
        },
        {
            "name": "GreyNoise",
            "url": f"https://viz.greynoise.io/ip/{enc}",
            "description": "Internet-wide noise classifier (benign / malicious / unknown).",
        },
        {
            "name": "AlienVault OTX",
            "url": f"https://otx.alienvault.com/indicator/ip/{enc}",
            "description": "Threat-intel pulses referencing this IP.",
        },
        {
            "name": "IPinfo",
            "url": f"https://ipinfo.io/{enc}",
            "description": "ASN, geolocation, and hosting provider.",
        },
        {
            "name": "Censys",
            "url": f"https://search.censys.io/hosts/{enc}",
            "description": "Internet-wide scan data and TLS certificates.",
        },
    ]


def _domain_links(domain: str) -> list[dict[str, Any]]:
    enc = quote_plus(domain)
    return [
        {
            "name": "VirusTotal",
            "url": f"https://www.virustotal.com/gui/domain/{enc}",
            "description": "AV verdicts, subdomains, passive DNS.",
        },
        {
            "name": "urlscan.io",
            "url": f"https://urlscan.io/search/#domain%3A{enc}",
            "description": "Recent crawls and screenshots of the domain.",
        },
        {
            "name": "AlienVault OTX",
            "url": f"https://otx.alienvault.com/indicator/domain/{enc}",
            "description": "Threat-intel pulses referencing this domain.",
        },
        {
            "name": "WHOIS (DomainTools)",
            "url": f"https://whois.domaintools.com/{enc}",
            "description": "Registrar, age, contact metadata.",
        },
        {
            "name": "Hybrid Analysis",
            "url": f"https://www.hybrid-analysis.com/search?query={enc}",
            "description": "Sandbox reports referencing this domain.",
        },
        {
            "name": "Google Safe Browsing",
            "url": f"https://transparencyreport.google.com/safe-browsing/search?url={enc}",
            "description": "Google's malware/phishing classification.",
        },
    ]


def _url_links(url: str) -> list[dict[str, Any]]:
    enc = quote_plus(url)
    return [
        {
            "name": "urlscan.io",
            "url": f"https://urlscan.io/search/#page.url%3A%22{enc}%22",
            "description": "Live crawl + DOM snapshot of the URL.",
        },
        {
            "name": "VirusTotal",
            "url": f"https://www.virustotal.com/gui/search/{enc}",
            "description": "Reputation across multiple engines.",
        },
        {
            "name": "Google Safe Browsing",
            "url": f"https://transparencyreport.google.com/safe-browsing/search?url={enc}",
            "description": "Malware / social-engineering classification.",
        },
    ]


def _hash_links(file_hash: str, kind: str) -> list[dict[str, Any]]:
    enc = quote_plus(file_hash)
    return [
        {
            "name": "VirusTotal",
            "url": f"https://www.virustotal.com/gui/file/{enc}",
            "description": f"AV verdicts and behavior for this {kind.upper()}.",
        },
        {
            "name": "MalwareBazaar",
            "url": f"https://bazaar.abuse.ch/sample/{enc}/",
            "description": "Sample metadata + downloadable artifact (research).",
        },
        {
            "name": "Hybrid Analysis",
            "url": f"https://www.hybrid-analysis.com/search?query={enc}",
            "description": "Sandbox detonation reports.",
        },
        {
            "name": "Triage",
            "url": f"https://tria.ge/s?q={enc}",
            "description": "Hatching Triage sandbox reports.",
        },
        {
            "name": "AlienVault OTX",
            "url": f"https://otx.alienvault.com/indicator/file/{enc}",
            "description": "Threat-intel pulses referencing the hash.",
        },
    ]


def _cve_links(cve: str) -> list[dict[str, Any]]:
    enc = quote_plus(cve.upper())
    return [
        {
            "name": "NVD",
            "url": f"https://nvd.nist.gov/vuln/detail/{enc}",
            "description": "Official NIST description, CVSS, references.",
        },
        {
            "name": "MITRE CVE",
            "url": f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={enc}",
            "description": "MITRE's canonical CVE record.",
        },
        {
            "name": "CVE Mitre (new)",
            "url": f"https://www.cve.org/CVERecord?id={enc}",
            "description": "Modernised cve.org record view.",
        },
        {
            "name": "Exploit-DB",
            "url": f"https://www.exploit-db.com/search?cve={enc}",
            "description": "Public PoC exploits indexed by CVE.",
        },
        {
            "name": "GitHub Advisories",
            "url": f"https://github.com/advisories?query={enc}",
            "description": "GHSA advisories referencing this CVE.",
        },
        {
            "name": "Vulners",
            "url": f"https://vulners.com/cve/{enc}",
            "description": "Cross-source aggregator (NVD + vendor + exploits).",
        },
    ]


def _mitre_links(technique: str) -> list[dict[str, Any]]:
    """
    Build an ATT&CK technique URL.
    Sub-techniques like T1110.003 → /techniques/T1110/003 on attack.mitre.org.
    """
    technique = technique.upper()
    if "." in technique:
        parent, sub = technique.split(".", 1)
        path = f"{parent}/{sub}"
    else:
        path = technique

    return [
        {
            "name": "MITRE ATT&CK",
            "url": f"https://attack.mitre.org/techniques/{path}/",
            "description": "Official technique definition, examples, mitigations.",
        },
        {
            "name": "ATT&CK Navigator",
            "url": "https://mitre-attack.github.io/attack-navigator/",
            "description": "Interactive matrix view (paste technique IDs to highlight).",
        },
        {
            "name": "Atomic Red Team",
            "url": f"https://github.com/redcanaryco/atomic-red-team/tree/master/atomics/{technique}",
            "description": "Test cases that emulate this technique.",
        },
    ]


def _email_links(email: str) -> list[dict[str, Any]]:
    enc = quote_plus(email)
    return [
        {
            "name": "Have I Been Pwned",
            "url": f"https://haveibeenpwned.com/account/{enc}",
            "description": "Whether this email appeared in known breaches.",
        },
        {
            "name": "EmailRep",
            "url": f"https://emailrep.io/{enc}",
            "description": "Reputation, age, and risk indicators.",
        },
    ]


def osint_links_for(indicator: str) -> dict[str, Any]:
    """
    Build the full OSINT link bundle for an indicator.

    Returns:
        {
            "indicator": "1.2.3.4",
            "type": "ip",
            "links": [ {name, url, description, ...}, ... ]
        }
    """
    s = (indicator or "").strip()
    kind = detect_indicator_type(s)

    if kind == "ip":
        links = _ip_links(s)
    elif kind == "ipv6":
        links = _ip_links(s)
    elif kind == "domain":
        links = _domain_links(s)
    elif kind == "url":
        links = _url_links(s)
    elif kind in ("sha256", "sha1", "md5"):
        links = _hash_links(s, kind)
    elif kind == "cve":
        links = _cve_links(s)
    elif kind == "mitre":
        links = _mitre_links(s)
    elif kind == "email":
        links = _email_links(s)
    else:
        links = []

    return {"indicator": s, "type": kind, "links": links}


# ---------------------------------------------------------------------------
# Indicator extraction from free-form text (e.g. an alert payload)
# ---------------------------------------------------------------------------

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HASH64_RE = re.compile(r"\b[A-Fa-f0-9]{64}\b")
_HASH40_RE = re.compile(r"\b[A-Fa-f0-9]{40}\b")
_HASH32_RE = re.compile(r"\b[A-Fa-f0-9]{32}\b")
_CVE_TEXT_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DOMAIN_TEXT_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|net|org|io|gov|mil|edu|co|cn|ru|uk|us|biz|info|xyz|top|live|cloud|dev|app|tech|me|tv|fr|de|jp|in)\b",
    re.IGNORECASE,
)


def extract_indicators(text: str) -> list[dict[str, str]]:
    """
    Extract a deduplicated list of indicators from free-form text.
    Returned in the order they appeared.

    Entries: {value, type}
    """
    if not text:
        return []

    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(value: str, kind: str) -> None:
        v = value.strip().rstrip(".,;:")
        if not v:
            return
        # Confirm the type using strict detection so partial matches get skipped
        confirmed = detect_indicator_type(v)
        if confirmed == "unknown":
            return
        key = (v.lower(), confirmed)
        if key in seen:
            return
        seen.add(key)
        found.append({"value": v, "type": confirmed})

    for match in _IPV4_RE.findall(text):
        add(match, "ip")
    for match in _HASH64_RE.findall(text):
        add(match, "sha256")
    for match in _HASH40_RE.findall(text):
        add(match, "sha1")
    for match in _HASH32_RE.findall(text):
        add(match, "md5")
    for match in _CVE_TEXT_RE.findall(text):
        add(match, "cve")
    for match in _DOMAIN_TEXT_RE.findall(text):
        add(match, "domain")

    return found
