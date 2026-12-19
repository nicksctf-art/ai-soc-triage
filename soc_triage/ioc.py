"""IOC extraction and defanging (stdlib only, offline)."""
from __future__ import annotations

import ipaddress
import re

_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_URL = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)

# File extensions that look like domains but are not.
_FAKE_TLDS = {"exe", "dll", "bat", "ps1", "txt", "log", "sys", "tmp", "dat", "json", "py", "sh", "dmp", "zip", "lnk", "msi", "vbs", "js"}


def refang(text: str) -> str:
    """Undo common defanging so patterns match (hxxp, [.], (.), [:])."""
    out = re.sub(r"hxxp", "http", text, flags=re.I)
    return out.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def defang(value: str) -> str:
    """Make an indicator safe to paste into chat/tickets."""
    return re.sub(r"^http", "hxxp", value, flags=re.I).replace(".", "[.]")


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def extract(text: str) -> dict[str, list[str]]:
    """Return de-duplicated IOCs found in ``text`` (sorted, refanged)."""
    t = refang(text)
    urls = sorted(set(_URL.findall(t)))
    ips = sorted({ip for ip in _IPV4.findall(t) if is_public_ip(ip)})
    hashes = set(_SHA256.findall(t))
    rest = _SHA256.sub(" ", t)
    hashes |= set(_SHA1.findall(rest))
    rest = _SHA1.sub(" ", rest)
    hashes |= set(_MD5.findall(rest))
    url_hosts = {re.sub(r"^https?://", "", u, flags=re.I).split("/")[0].split(":")[0].lower() for u in urls}
    no_urls = _URL.sub(" ", t)
    domains = {
        d.lower()
        for d in _DOMAIN.findall(no_urls)
        if d.rsplit(".", 1)[-1].lower() not in _FAKE_TLDS and not _IPV4.fullmatch(d)
    } | {h for h in url_hosts if not _IPV4.fullmatch(h)}
    return {
        "urls": urls,
        "ips": ips,
        "domains": sorted(domains),
        "hashes": sorted(h.lower() for h in hashes),
    }
