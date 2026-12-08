"""IP reputation from AbuseIPDB and GreyNoise Community, for the
ip_reputation tool. Off unless DFIR_INTEL=1: every lookup sends
the address to those services, so real cases stay offline
unless the analyst turns it on.
"""
import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from cache_root import cache_root

ENV = Path.home() / ".config" / "dfir-agent" / "intel.env"
CACHE = cache_root() / "intel"
CACHE_DAYS = 7
TIMEOUT = 15


def _keys():
    if not ENV.exists() or ENV.stat().st_mode & 0o077:
        return {}
    out = {}
    for line in ENV.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip("'\"")
    return out


def enabled():
    """On only when asked for and a key is there."""
    k = _keys()
    return (os.environ.get("DFIR_INTEL") == "1"
            and bool(k.get("ABUSEIPDB_KEY") or k.get("GREYNOISE_KEY")))


def public(ip):
    """A routable address worth asking about."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return a.is_global


def _get(url, headers):
    req = urllib.request.Request(url, headers={
        "Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            try:
                return json.load(e)
            except ValueError:
                return {"_status": 404}
        return {"_error": f"HTTP {e.code}"}
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        return {"_error": type(e).__name__}


def _abuseipdb(ip, key):
    q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    d = _get(f"https://api.abuseipdb.com/api/v2/check?{q}",
             {"Key": key})
    if "_error" in d:
        return f"AbuseIPDB: lookup failed ({d['_error']})"
    d = d.get("data") or {}
    bits = [f"abuse confidence {d.get('abuseConfidenceScore')}%",
            f"{d.get('totalReports')} reports in 90 days"
            + (f" (last {d.get('lastReportedAt')})"
               if d.get("lastReportedAt") else ""),
            f"{d.get('usageType') or 'usage unknown'}",
            f"{d.get('isp') or '?'} ({d.get('countryCode') or '?'})"]
    if d.get("isTor"):
        bits.append("a Tor exit node")
    return "AbuseIPDB: " + "; ".join(bits)


def _greynoise(ip, key):
    d = _get(f"https://api.greynoise.io/v3/community/{ip}",
             {"key": key})
    if "_error" in d:
        return f"GreyNoise: lookup failed ({d['_error']})"
    if d.get("_status") == 404 or (not d.get("noise")
                                   and not d.get("riot")):
        return ("GreyNoise: not observed scanning the internet "
                "(not internet background noise)")
    if d.get("riot"):
        return (f"GreyNoise: a known benign service "
                f"({d.get('name') or '?'})")
    return (f"GreyNoise: seen scanning the internet, classified "
            f"{d.get('classification') or '?'}"
            + (f" ({d.get('name')})" if d.get("name")
               and d.get("name") != "unknown" else "")
            + f", last seen {d.get('last_seen') or '?'}")


def lookup(ip):
    """One line per service for a public address, cached."""
    ip = str(ip).strip()
    if not public(ip):
        return (f"{ip} is not a public address (private, loopback "
                "or a documentation range): nothing to look up.")
    if not enabled():
        return ("IP reputation lookups are off for this case "
                "(DFIR_INTEL is not set): say in Next steps that "
                f"{ip} should be checked against threat "
                "intelligence.")
    CACHE.mkdir(parents=True, exist_ok=True)
    f = CACHE / f"{ip.replace(':', '_')}.json"
    if f.exists() and time.time() - f.stat().st_mtime < CACHE_DAYS * 86400:
        got = json.loads(f.read_text())
    else:
        k = _keys()
        got = {"when": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime()), "lines": []}
        if k.get("ABUSEIPDB_KEY"):
            got["lines"].append(_abuseipdb(ip, k["ABUSEIPDB_KEY"]))
        if k.get("GREYNOISE_KEY"):
            got["lines"].append(_greynoise(ip, k["GREYNOISE_KEY"]))
        if not any("lookup failed" in x for x in got["lines"]):
            tmp = f.with_suffix(".tmp")
            tmp.write_text(json.dumps(got))
            os.replace(tmp, f)
    return result_text(ip, got)


def result_text(ip, got):
    """The lookup's answer: the address, then each service's line
    as a Row (third-party text: one column)."""
    import rows as R
    return (f"{ip} (looked up {got['when']}; third-party "
            "reputation, not proof of what this address did here):\n"
            + "\n".join(R.show([R.Row("IP reputation", "{line}",
                                       {"line": x})
                                 for x in got["lines"]])))
