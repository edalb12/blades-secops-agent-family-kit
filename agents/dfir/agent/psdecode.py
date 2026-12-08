"""Encoded PowerShell, decoded in code: base64 and its gzip/deflate
layers, the summary lines of a decoded script (Rows), and shellcode's
connect-back address."""
import base64
import gzip
import re
import zlib

import rows as R
from mark_tables import PS_BEHAVIOURS, PS_KEYWORDS


PS_ENC = re.compile(r"-e[a-z]*\s+['\"]?([A-Za-z0-9+/=]{20,})", re.I)
PS_B64 = re.compile(
    r"FromBase64String\(\s*['\"]+([A-Za-z0-9+/=]{40,})['\"]", re.I
)


def _strings(x, key=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _strings(v, k)
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v, key)
    elif isinstance(x, str):
        yield key, x

def _ps_decode(blob, utf16, depth=0):
    blob = blob + "=" * (-len(blob) % 4)
    try:
        raw = base64.b64decode(blob)
    except Exception:
        return None, []
    for layer, f in (
        ("gzip", gzip.decompress),
        ("deflate", lambda b: zlib.decompress(b, -15)),
        ("", lambda b: b),
    ):
        try:
            data = f(raw)
        except Exception:
            continue
        for enc in (
            ("utf-16-le", "utf-8")
            if utf16 and not layer
            else ("utf-8", "utf-16-le")
        ):
            try:
                text = data.decode(enc)
            except UnicodeDecodeError:
                continue
            if text and sum(
                c.isprintable() or c in "\r\n\t" for c in text
            ) >= 0.9 * len(text):
                layers = ["base64"] + ([layer] if layer else [])
                inner = PS_B64.search(text)
                if inner and depth < 3:
                    t2, l2 = _ps_decode(inner.group(1), False, depth + 1)
                    if t2:
                        return (
                            text + "\n--- nested payload ---\n" + t2,
                            layers + l2,
                        )
                return text, layers
    return None, []

def _c2_from_shellcode(raw):
    """IP:port from Metasploit-style reverse-TCP shellcode.
    x86 pushes the IP then 0x0002 + port; x64 loads one
    8-byte sockaddr (02 00 port ip) into r12."""
    hits = []
    for m in re.finditer(rb"\x68(.{4})\x68\x02\x00(.{2})",
                         raw, re.S):
        ip, port = m.group(1), m.group(2)
        hits.append((ip, port))
    for m in re.finditer(rb"\x49\xbc\x02\x00(.{2})(.{4})",
                         raw, re.S):
        hits.append((m.group(2), m.group(1)))
    return sorted({".".join(str(b) for b in ip)
                   + f":{int.from_bytes(pt, 'big')}"
                   for ip, pt in hits})


def _ps_lines(text):
    """Indented summary lines for one decoded script."""
    out = []
    low = text.lower()
    urls = sorted(set(re.findall(r"https?://[^\s'\"<>)]+", text)))[:5]
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))[:5]
    kws = [k for k in PS_KEYWORDS if k in low]
    sec = "Decoded PowerShell"
    if urls:
        out.append(R.Row(sec, "    URLs: {urls}", {"urls": ", ".join(urls)}))
    if ips:
        out.append(R.Row(sec, "    IPs: {ips}", {"ips": ", ".join(ips)}))
    if kws:
        out.append(R.Row(sec, "    keywords: " + ", ".join(kws)))
    beh = [
        name
        for name, need in PS_BEHAVIOURS
        if all(any(k in low for k in grp) for grp in need)
    ]
    if beh:
        out.append(R.Row(sec, "    behaviour (detected in code): "
                         + "; ".join(beh)))
    blobs, c2 = [], []
    for b in PS_B64.findall(text):
        try:
            raw = base64.b64decode(b + "=" * (-len(b) % 4))
        except Exception:
            continue
        if raw[:2] == b"\x1f\x8b":
            continue
        if sum(32 <= c < 127 for c in raw) < 0.7 * len(raw):
            blobs.append(len(raw))
            c2 += _c2_from_shellcode(raw)
    if blobs:
        out.append(R.Row(
            sec, "    embedded binary payload(s): "
            + ", ".join(str(n) + " bytes" for n in blobs)
            + " (not decodable as text; likely shellcode)"))
    if c2:
        out.append(R.Row(sec, "    C2 connect-back address in shellcode "
                         "(matches Metasploit reverse-TCP layout): {c2}",
                         {"c2": ", ".join(sorted(set(c2)))}))
    flat = " ".join(text.split())
    out.append(R.Row(sec, "    decoded (start): {text}", {"text": flat[:350]}))
    if len(flat) > 700:
        out.append(R.Row(sec, "    decoded (end): {text}",
                         {"text": flat[-350:]}))
    return out


def _reg_decode(blob):
    """Decode a registry-stored PowerShell payload."""
    text, layers = _ps_decode(blob, True)
    if not text:
        return ["    could not decode as base64 text"]
    return ([f"    layers: {' > '.join(layers)}; "
             f"{len(text)} chars"]
            + R.show(_ps_lines(text)))
