"""What a report must name for a marked line of a text block, the marks
after triage._need's first ones: _need's chain cut into
stages, each the chain's original lines, each ending in the next. The
upload-failed mark's text moves with them. Behaviour unchanged; triage
imports every name back.
"""
import disk
import mail
import re
from secops_agent_core.readers import network as net
FAILED_MARK = "<- upload failed: the capture shows no reply from"


def _need_e(low, body):
    """_need's marks, the last: a scanner or credential tool by its maker, an
    archive made and deleted, data theft searches, an account in a URL,
    a cloud storage client; [] when none."""
    if any(m.lower() in low for _, m in disk.TOOLS[:1]
           + disk.TOOLS[3:]):
        made = re.search(r"\[([^\]|]+?)\s*(?:\|\s*([^\]]+))?\]",
                         body)
        if made and made.group(2):
            return [made.group(2).split()[0]]
        if made:
            return [made.group(1).strip()]
        m = re.search(r"([^\\/\s]+\.exe)\b", body)
        return [m.group(1)] if m else []
    if "<- archive" in low and " s after first step" in low:
        m = re.search(r"<- archive, first named ([^;]+)", low)
        if m:
            return [m.group(1).strip()]
        m = re.search(r" deleted (\S.*)$", body.strip())
        name = (m.group(1).replace("/", "\\")
                .rsplit("\\", 1)[-1].strip() if m else "")
        return [name] if name else []
    if disk.SEARCH_MARK.lower() in low:
        terms = body.rsplit("  ", 1)[-1].strip()
        return [terms] if terms else []
    m = re.search(r"<- account named in url: (\S+@\S+)", low)
    if m:
        return [m.group(1)]
    if disk.CLOUD_MARK.lower() in low:
        m = disk.CLOUD.search(body)
        name = m.group(0).lower() if m else ""
        return (["google drive", "googledrive"]
                if name.startswith("google") else
                [name] if name else [])
    return []


def _need_d(low, body):
    """_need's marks, continued: deleted mail and threads, a volume label, a
    retyped file, an executable just before; then _need_e."""
    if mail.DELETED_MARK in low or mail.THREAD_MARK in low:
        m = re.search(r'"(?:(?:re|fw|fwd):\s*)*([^"]+?)[!.?]*"',
                      body)
        return [m.group(1).strip()] if m else []
    if disk.VOLUME_MARK in low:
        m = re.search(r"volume label: (.+?) \(", body)
        return [m.group(1).strip()] if m else []
    if disk.TYPE_MARK.lower() in low:
        new = body.split("  ->  ")[-1].split(" in ")[0]
        return [new.strip()] if new.strip() else []
    if disk.BEFORE_MARK.lower() in low:
        m = re.search(r"([^\\/\s]+\.(?:exe|dll|ps1|bat|cmd|vbs|"
                      r"hta|scr|msi))\b", body)
        return [m.group(1)] if m else []
    return _need_e(low, body)


def _need_c(low, body):
    """_need's marks, continued: a file a command started, web folders, a
    possible successful login, near the anchor, persistence; then _need_d."""
    if net.START_MARK.lower() in low:
        return [m.group(0).lstrip(".") for m in
                net.START_FILE.finditer(body)]
    if net.WEB_MARK.lower() in low:
        m = re.search(r"folder \(([^)]+)\)", low)
        return ([m.group(1), "supply chain", "t1195"]
                if m else [])
    if "possible successful login" in low:
        m = re.search(r"password=([^&\s]+)", body)
        return [m.group(1)] if m else []
    if disk.NEAR_MARK.lower() in low:
        m = re.search(r"https?://([^/:\s]+)", body)
        return [m.group(1)] if m else []
    if disk.PERSIST_MARK.lower() in low:
        m = re.search(r"([\w .-]+\.(?:exe|dll|bat|ps1|vbs|"
                      r"cmd|hta|scr))\b", body)
        return [m.group(1).strip()] if m else []
    return _need_d(low, body)


def _need_b(low, body):
    """_need's marks, continued: wiped files, anti-forensics tools, cleaners,
    the recycle bin, another drive, failed logons, zone transfers, shell
    commands; then _need_c."""
    if disk.WIPE_MARK.lower() in low:
        m = re.search(r"\s(\S.*?)\s+\(\d+ renames\)", body)
        parts = (m.group(1).replace("/", "\\").split("\\")
                 if m else [])
        if len(parts) < 2:
            return parts
        tail = parts[-2:]
        return ["\\".join(tail), "/".join(tail)]
    if "<- an anti-forensics tool" in low:
        names = {w.replace(" ", "") for w in
                 disk.ANTI.findall(body)}
        if names & {"ccleaner", "ccsetup"}:
            names |= {"ccleaner", "ccsetup"}
        return sorted(names)
    if disk.CLEAN_MARK.lower() in low:
        m = re.search(r"([^\\/\s{}]+)\.exe\b", body)
        return [m.group(1)] if m else []
    if disk.BIN_MARK.lower() in low:
        return ["recycle bin", "$recycle.bin"]
    if disk.DISC_MARK.lower() in low:
        return list(dict.fromkeys(
            m.group(2) for m in
            disk.OTHER_DRIVE.finditer(body)))[:1]
    if FAILED_MARK.lower() in low:
        return [low.split(FAILED_MARK.lower(), 1)[1].strip()]
    if "zone transfer (axfr) requested" in low:
        return ["zone transfer", "axfr"]
    if net.CMD_MARK.lower() in low:
        cmd = body.split("=", 1)[-1]
        words = re.findall(r"[|;&`]\s*([a-z][\w.-]{3,})", cmd)
        words += re.findall(r"/[\w./-]{4,}", cmd)
        return [w for w in words if not re.fullmatch(
            r"(/usr)?(/bin/)?(ba|z|da)?sh|bash", w)]
    return _need_c(low, body)


def _need_a(low, body):
    """_need's marks, continued: a ransom note's own phrases; then _need_b."""
    if disk.NOTE_MARK.lower() in low:
        text = low.split(disk.NOTE_MARK.lower(), 1)[1]
        bits = [b.strip(" .!?\"'") for b in re.split(r" / |[.!?]", text)]
        return [b for b in bits if len(b) >= 8] or [text.strip()]
    return _need_b(low, body)
