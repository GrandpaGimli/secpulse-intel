#!/usr/bin/env python3
"""SecPulse v3 Threat-Intel Digest Aggregator (GitHub Actions + Termux friendly)."""

import base64
import csv
import hashlib
import html
import io
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from nacl.signing import SigningKey
    HAS_NACL = True
except ImportError:
    HAS_NACL = False

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

try:
    from sigma.collection import SigmaCollection
    from sigma.plugins import InstalledSigmaPlugins
    HAS_PYSIGMA = True
except ImportError:
    HAS_PYSIGMA = False

OTA_DIR = "ota"
WATCHLIST_PATH = os.getenv("WATCHLIST_PATH", "watchlist.json")
DIGEST_PATH = os.path.join(OTA_DIR, "intel_digest.json")
DIGEST_SIG_PATH = os.path.join(OTA_DIR, "intel_digest.json.sig")
MANIFEST_PATH = os.path.join(OTA_DIR, "kb_manifest.json")
EPSS_CACHE_PATH = os.path.join(OTA_DIR, "epss_history.json")
STATE_PATH = os.path.join(OTA_DIR, "intel_state.json")
SIGMA_DIR = os.getenv("SIGMA_DIR", ".cache/sigma")

CISA_KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/refs/heads/develop/known_exploited_vulnerabilities.json"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EUVD_KEV_URL = "https://euvdservices.enisa.europa.eu/api/kev/dump"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"
CVELIST_V5_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"
VULNCHECK_KEV_URL = "https://api.vulncheck.com/v3/backup/vulncheck-kev"
VULNCHECK_IA_URL = "https://api.vulncheck.com/v3/index/initial-access-community?limit=100"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_CSV_BASE = "https://urlhaus-api.abuse.ch/v2/files/exports/"

MIN_KEV_ROWS = 1000
MAX_SSVC_FETCH_PER_RUN = 25
MAX_NTFY_PER_RUN = 10
EPSS_RETENTION_DAYS = 90
UA = "SecPulse-Intel-Aggregator/3.0"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)
SIGMA_CVE_RE = re.compile(r"\bcve\.(\d{4})-(\d{4,19})\b", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URGENCY_RE = re.compile(
    r"\b(out-of-band|oob\b|zero-day|0-day|actively exploited|in the wild|no patch|unpatched|workaround|mitigation|emergency)\b",
    re.I,
)

BUCKET_RANK = {"none": 0, "low": 1, "elevated_10": 2, "high_50": 3}

BOD_2604_CHECKLIST = [
    {"step": 1, "phase": "Scoping", "window": "0-2h", "action": "Identify vulnerable/exposed assets and verify patch version status."},
    {"step": 2, "phase": "Preserve & Collect Volatile Evidence", "window": "2-24h", "action": "Capture logs, memory/triage artifacts, and configs BEFORE patching or rebooting."},
    {"step": 3, "phase": "Critical Patching & Stabilization", "window": "2-24h", "action": "Apply vendor patch or mitigation and rotate any exposed keys/secrets."},
    {"step": 4, "phase": "Contain & Control", "window": "6-24h", "action": "Isolate confirmed compromised hosts and restrict egress without tipping off the actor."},
    {"step": 5, "phase": "Triage Analysis", "window": "24-48h", "action": "Hunt for pre-patch compromise indicators using attached Sigma/EDR queries and IOCs."},
]

DEFAULT_STACK_RULES = [
    ("Windows / IIS", 25, r"\b(windows server|windows 1[01]|\biis\b|http\.sys|w3wp|msrc|kb5\d{6})\b"),
    (".NET / ASP.NET", 25, r"\b(\.net framework|asp\.net|machinekey|viewstate)\b"),
    ("M365 / Entra", 25, r"\b(microsoft 365|entra id|active directory|intune|purview|exchange|sharepoint|azure|api management)\b"),
    ("Infra / Remote", 22, r"\b(hyper-v|\brdp\b|\bvpn\b|powershell)\b"),
    ("RMM / PSA", 25, r"\b(n-able|screenconnect|connectwise|halopsa|\brmm\b)\b"),
    ("EDR / Endpoint", 22, r"\b(sentinelone|crowdstrike|falcon|defender for endpoint|bitdefender)\b"),
    ("Perimeter", 18, r"\b(fortinet|fortigate|fortios|fortimanager|fortianalyzer|palo alto|pan-os|cisco|secure email)\b"),
]

DEFAULT_FEEDS = [
    ("MSRC", "https://api.msrc.microsoft.com/update-guide/rss"),
    ("CISA Alerts", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("Zero Day Initiative", "https://www.zerodayinitiative.com/rss/published/"),
    ("ANY.RUN Malware", "https://any.run/cybersecurity-blog/category/malware-analysis/feed/"),
]

SECRET_VALUES = [
    v for v in (
        os.getenv("NTFY_TOPIC", "").strip(),
        os.getenv("ABUSECH_AUTH_KEY", "").strip(),
        os.getenv("VULNCHECK_TOKEN", "").strip(),
        os.getenv("DIGEST_ED25519_PRIVKEY_B64", "").strip(),
    ) if len(v) >= 6
]


def redact(text: str) -> str:
    out = str(text)
    for secret in SECRET_VALUES:
        out = out.replace(secret, "[REDACTED]")
    return out


def log(msg: str) -> None:
    print(redact(msg), flush=True)


def http_bytes(url: str, post_data=None, headers: dict | None = None, timeout: int = 25) -> bytes:
    hdrs = {"User-Agent": UA}
    if headers:
        hdrs.update(headers)
    data = None
    if post_data is not None:
        if isinstance(post_data, (bytes, bytearray)):
            data = bytes(post_data)
        else:
            data = json.dumps(post_data).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception as exc:
        raise RuntimeError(redact(f"{type(exc).__name__}: {exc}")) from None


def http_json(url: str, post_data=None, headers: dict | None = None, timeout: int = 25):
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    raw = http_bytes(url, post_data=post_data, headers=hdrs, timeout=timeout)
    return json.loads(raw.decode("utf-8", errors="replace"))


def defang(value: str) -> str:
    s = (value or "").strip()
    s = re.sub(r"^https://", "hxxps://", s, flags=re.I)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.I)
    s = re.sub(r"\.(?=[A-Za-z0-9])", "[.]", s)
    return s


def extract_ipv4(value: str) -> str | None:
    m = IPV4_RE.search(value or "")
    if not m:
        return None
    ip = m.group(0)
    if all(0 <= int(o) <= 255 for o in ip.split(".")):
        return ip
    return None


def enrich_ioc(ioc_val: str, ioc_type: str, malware: str, confidence: int, first_seen: str, source: str) -> dict:
    clean = (ioc_val or "").strip()
    ip = extract_ipv4(clean)
    return {
        "ioc": clean,
        "defanged": defang(clean),
        "type": ioc_type,
        "malware": malware,
        "confidence": confidence,
        "first_seen": first_seen,
        "source": source,
        "vtUrl": f"https://www.virustotal.com/gui/search/{urllib.parse.quote(clean, safe='')}" if clean else "",
        "greynoiseUrl": f"https://viz.greynoise.io/ip/{ip}" if ip else "",
        "shodanUrl": f"https://www.shodan.io/host/{ip}" if ip else "",
    }


def load_watchlist() -> tuple[list[tuple[str, int, re.Pattern]], list[tuple[str, str]], dict]:
    default_rules = [(t, w, re.compile(p, re.I)) for t, w, p in DEFAULT_STACK_RULES]
    default_flash = {
        "onNewCisaKev": True,
        "onForensicTriage": True,
        "onSsvcActive": True,
        "onSsvcAutoTotal": True,
        "onEpssUpwardCrossing": [0.10, 0.50],
    }
    if not os.path.exists(WATCHLIST_PATH):
        return default_rules, DEFAULT_FEEDS, default_flash
    try:
        cfg = json.load(open(WATCHLIST_PATH, "r", encoding="utf-8"))
        rules = []
        for r in cfg.get("stackRules", []):
            if r.get("tag") and r.get("pattern"):
                rules.append((r["tag"], int(r.get("weight", 20)), re.compile(r["pattern"], re.I)))
        feeds = [(f["name"], f["url"]) for f in cfg.get("feeds", []) if f.get("name") and f.get("url")]
        flash = {**default_flash, **(cfg.get("flashAlertRules") or {})}
        return (rules or default_rules), (feeds or DEFAULT_FEEDS), flash
    except Exception as exc:
        log(f"[WARN] Invalid watchlist.json, using defaults: {exc}")
        return default_rules, DEFAULT_FEEDS, default_flash


def load_json_safe(path: str, fallback):
    if not os.path.exists(path):
        return fallback
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return fallback


def epss_bucket(score: float) -> str:
    if score >= 0.50:
        return "high_50"
    if score >= 0.10:
        return "elevated_10"
    if score > 0.0:
        return "low"
    return "none"


def kev_entry_min(v: dict) -> dict:
    req = (v.get("requiredAction") or "").strip()
    return {
        "dateAdded": v.get("dateAdded", ""),
        "dueDate": v.get("dueDate", ""),
        "forensicTriage": str(v.get("forensicTriage", "No")).strip().lower() == "yes",
        "knownRansomware": v.get("knownRansomwareCampaignUse", "Unknown"),
        "reqHash": hashlib.sha256(req.encode("utf-8")).hexdigest()[:8] if req else "",
    }


def fetch_cisa_kev(status: dict) -> tuple[dict, bool]:
    errors = []
    for label, url in (("mirror", CISA_KEV_MIRROR_URL), ("cisa", CISA_KEV_URL)):
        try:
            raw = http_json(url, timeout=30)
            vulns = raw.get("vulnerabilities", [])
            if len(vulns) < MIN_KEV_ROWS:
                raise RuntimeError(f"Row-count guard triggered ({len(vulns)} < {MIN_KEV_ROWS})")
            kev_map = {v["cveID"].upper(): v for v in vulns if v.get("cveID")}
            status["cisa_kev"] = {"status": "ok", "source": label, "count": len(kev_map)}
            return kev_map, True
        except Exception as exc:
            errors.append(f"{label}: {exc}")
    status["cisa_kev"] = {"status": "error", "detail": "; ".join(errors)[:240], "count": 0}
    log(f"[WARN] CISA KEV fetch failed: {'; '.join(errors)}")
    return {}, False


def fetch_euvd_kev(status: dict) -> dict[str, dict]:
    try:
        raw = http_json(EUVD_KEV_URL, timeout=30)
        rows = raw if isinstance(raw, list) else (
            raw.get("data") or raw.get("items") or raw.get("vulnerabilities") or raw.get("results") or []
        )
        mapping: dict[str, dict] = {}
        if isinstance(rows, dict):
            rows = list(rows.values())
        for row in rows:
            blob = json.dumps(row)
            cves = {m.upper() for m in CVE_RE.findall(blob)}
            euvd_id = row.get("id") or row.get("euvdId") or "" if isinstance(row, dict) else ""
            src = row.get("source") or row.get("origin") or "euvd" if isinstance(row, dict) else "euvd"
            for cve in cves:
                mapping[cve] = {"euvdId": str(euvd_id), "source": str(src)}
        status["euvd_kev"] = {"status": "ok", "count": len(mapping)}
        return mapping
    except Exception as exc:
        status["euvd_kev"] = {"status": "error", "detail": redact(str(exc))[:240], "count": 0}
        log(f"[WARN] EUVD KEV fetch failed: {exc}")
        return {}


def fetch_vulncheck_kev(status: dict) -> set[str]:
    token = os.getenv("VULNCHECK_TOKEN", "").strip()
    if not token:
        status["vulncheck_kev"] = {"status": "skipped_no_key", "count": 0}
        return set()
    try:
        meta = http_json(VULNCHECK_KEV_URL, headers={"Authorization": f"Bearer {token}"}, timeout=30)
        data = meta.get("data") or []
        cves: set[str] = set()
        if data and isinstance(data[0], dict) and data[0].get("url"):
            zip_bytes = http_bytes(data[0]["url"], timeout=60)
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                for name in zf.namelist():
                    if name.endswith(".json"):
                        parsed = json.loads(zf.read(name).decode("utf-8", errors="replace"))
                        if isinstance(parsed, list):
                            for item in parsed:
                                for c in (item.get("cve") or []):
                                    cves.add(str(c).upper())
                                if item.get("cveID"):
                                    cves.add(str(item["cveID"]).upper())
        else:
            for item in data:
                for c in (item.get("cve") or []):
                    cves.add(str(c).upper())
        status["vulncheck_kev"] = {"status": "ok", "count": len(cves)}
        return cves
    except Exception as exc:
        status["vulncheck_kev"] = {"status": "error", "detail": redact(str(exc))[:240], "count": 0}
        log(f"[WARN] VulnCheck KEV failed: {exc}")
        return set()


def fetch_vulncheck_ia(status: dict) -> dict[str, list[str]]:
    token = os.getenv("VULNCHECK_TOKEN", "").strip()
    if not token:
        status["vulncheck_ia"] = {"status": "skipped_no_key", "count": 0}
        return {}
    try:
        res = http_json(VULNCHECK_IA_URL, headers={"Authorization": f"Bearer {token}"}, timeout=30)
        refs_by_cve: dict[str, list[str]] = {}
        for row in (res.get("data") or []):
            blob = json.dumps(row)
            cves = {m.upper() for m in CVE_RE.findall(blob)}
            links = []
            for key in ("url", "reference", "references", "pcap", "snort", "suricata", "sigma", "yara"):
                val = row.get(key)
                if isinstance(val, str) and val.startswith("http"):
                    links.append(val)
                elif isinstance(val, list):
                    links.extend(x for x in val if isinstance(x, str) and x.startswith("http"))
            for cve in cves:
                bucket = refs_by_cve.setdefault(cve, [])
                for l in links:
                    if l not in bucket and len(bucket) < 5:
                        bucket.append(l)
        status["vulncheck_ia"] = {"status": "ok", "count": len(refs_by_cve)}
        return refs_by_cve
    except Exception as exc:
        status["vulncheck_ia"] = {"status": "error", "detail": redact(str(exc))[:240], "count": 0}
        log(f"[WARN] VulnCheck IA failed: {exc}")
        return {}


def fetch_epss_batch(cves: list[str], status: dict) -> dict[str, float]:
    scores: dict[str, float] = {}
    errors = 0
    for i in range(0, len(cves), 80):
        chunk = ",".join(cves[i : i + 80])
        try:
            res = http_json(FIRST_EPSS_URL.format(cves=chunk), timeout=25)
            for row in res.get("data", []):
                scores[row["cve"].upper()] = float(row.get("epss", 0.0))
        except Exception as exc:
            errors += 1
            log(f"[WARN] EPSS chunk failed: {exc}")
    status["epss"] = {
        "status": "ok" if errors == 0 or scores else "error",
        "count": len(scores),
        "failedChunks": errors,
    }
    return scores


def fetch_cisa_ssvc(cve_ids: list[str], ssvc_cache: dict, now_dt: datetime, status: dict) -> None:
    fetched = 0
    errors = 0
    for cve_id in cve_ids:
        cached = ssvc_cache.get(cve_id)
        if cached:
            try:
                checked = datetime.fromisoformat(cached["checkedAt"])
                ttl = timedelta(days=7) if cached.get("exploitation") != "unknown" else timedelta(hours=24)
                if now_dt - checked < ttl:
                    continue
            except Exception:
                pass
        if fetched >= MAX_SSVC_FETCH_PER_RUN:
            break
        parts = cve_id.split("-")
        if len(parts) != 3 or not parts[2].isdigit():
            continue
        year, num = parts[1], parts[2]
        bucket = f"{num[:-3]}xxx" if len(num) > 3 else "0xxx"
        url = CVELIST_V5_URL.format(year=year, bucket=bucket, cve=cve_id)
        out = {"exploitation": "unknown", "automatable": "unknown", "technicalImpact": "unknown", "checkedAt": now_dt.isoformat()}
        try:
            record = http_json(url, timeout=15)
            for adp in record.get("containers", {}).get("adp", []):
                if "cisa" not in (adp.get("title") or "").lower():
                    continue
                for metric in adp.get("metrics", []):
                    other = metric.get("other") or {}
                    if str(other.get("type", "")).lower() != "ssvc":
                        continue
                    for opt in other.get("content", {}).get("options", []):
                        for k, v in opt.items():
                            kl = k.lower()
                            if kl == "exploitation":
                                out["exploitation"] = str(v).lower()
                            elif kl == "automatable":
                                out["automatable"] = str(v).lower()
                            elif kl == "technical impact":
                                out["technicalImpact"] = str(v).lower()
            ssvc_cache[cve_id] = out
            fetched += 1
        except Exception as exc:
            errors += 1
            ssvc_cache[cve_id] = out
            fetched += 1
            if errors <= 2:
                log(f"[WARN] SSVC {cve_id} failed: {exc}")
    status["cisa_ssvc"] = {"status": "ok", "fetchedThisRun": fetched, "cachedCount": len(ssvc_cache), "errors": errors}


def fetch_threatfox_iocs(status: dict) -> list[dict]:
    auth_key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not auth_key:
        status["threatfox"] = {"status": "skipped_no_key", "count": 0}
        return []
    try:
        res = http_json(
            THREATFOX_URL,
            post_data={"query": "get_iocs", "days": 2},
            headers={"Auth-Key": auth_key},
            timeout=25,
        )
        iocs = [
            enrich_ioc(
                item.get("ioc", ""),
                item.get("ioc_type", ""),
                item.get("malware_printable", ""),
                int(item.get("confidence_level", 0) or 0),
                item.get("first_seen", ""),
                "ThreatFox",
            )
            for item in (res.get("data") or [])[:30]
            if item.get("ioc")
        ]
        status["threatfox"] = {"status": "ok", "count": len(iocs)}
        return iocs
    except Exception as exc:
        status["threatfox"] = {"status": "error", "detail": redact(str(exc))[:240], "count": 0}
        log(f"[WARN] ThreatFox failed: {exc}")
        return []


def fetch_urlhaus_iocs(status: dict) -> list[dict]:
    auth_key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    if not auth_key:
        status["urlhaus"] = {"status": "skipped_no_key", "count": 0}
        return []
    try:
        url = f"{URLHAUS_CSV_BASE}{auth_key}/recent.csv"
        raw = http_bytes(url, timeout=30).decode("utf-8", errors="replace")
        lines = [ln for ln in raw.splitlines() if ln and not ln.startswith("#")]
        reader = csv.reader(lines)
        iocs = []
        for row in reader:
            if len(row) < 6:
                continue
            # id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter
            dateadded, ioc_url, threat, tags = row[1], row[2], row[5], (row[6] if len(row) > 6 else "")
            if not ioc_url:
                continue
            iocs.append(enrich_ioc(ioc_url, "url", f"{threat} {tags}".strip(), 75, dateadded, "URLhaus"))
            if len(iocs) >= 20:
                break
        status["urlhaus"] = {"status": "ok", "count": len(iocs)}
        return iocs
    except Exception as exc:
        status["urlhaus"] = {"status": "error", "detail": redact(str(exc))[:240], "count": 0}
        log(f"[WARN] URLhaus failed: {exc}")
        return []


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def child_text(elem: ET.Element, *names: str) -> str:
    wanted = {n.lower() for n in names}
    for ch in elem:
        if local_name(ch.tag).lower() in wanted:
            txt = "".join(ch.itertext()).strip()
            if txt:
                return txt
    return ""


def child_link(elem: ET.Element) -> str:
    for ch in elem:
        if local_name(ch.tag).lower() == "link":
            href = (ch.attrib.get("href") or "").strip()
            if href:
                return href
            txt = (ch.text or "").strip()
            if txt:
                return txt
    return ""


def clean_html(raw: str) -> str:
    text = html.unescape(raw or "")
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()[:600]


def parse_feed_items(feeds: list[tuple[str, str]], status: dict) -> list[dict]:
    items = []
    feed_status = {}
    for source_name, url in feeds:
        try:
            raw = http_bytes(url, timeout=25)
            root = ET.fromstring(raw)
            count = 0
            entries = [el for el in root.iter() if local_name(el.tag).lower() in ("item", "entry")]
            for node in entries[:25]:
                title = clean_html(child_text(node, "title"))
                link = child_link(node)
                desc = clean_html(child_text(node, "description", "summary", "content", "encoded"))
                pub = child_text(node, "pubDate", "updated", "published")
                if title:
                    items.append({
                        "source": source_name,
                        "title": title,
                        "link": link,
                        "summary": desc,
                        "publishedAt": pub or None,
                    })
                    count += 1
            feed_status[source_name] = {"status": "ok", "count": count}
        except Exception as exc:
            feed_status[source_name] = {"status": "error", "detail": redact(str(exc))[:160], "count": 0}
            log(f"[WARN] Feed {source_name} failed: {exc}")
    status["feeds"] = {
        "status": "ok" if any(v["status"] == "ok" for v in feed_status.values()) else "error",
        "sources": feed_status,
    }
    return items


def index_sigma_rules(sigma_root: str, status: dict) -> dict[str, list[dict]]:
    index: dict[str, list[dict]] = {}
    base = Path(sigma_root)
    if not base.exists():
        status["sigma_rules"] = {"status": "skipped_not_cloned", "count": 0}
        return index
    scanned = 0
    for yml_path in base.rglob("*.yml"):
        scanned += 1
        try:
            raw = yml_path.read_text(encoding="utf-8", errors="replace")
            matches = {f"CVE-{y}-{n}" for y, n in SIGMA_CVE_RE.findall(raw)}
            matches |= {m.upper() for m in CVE_RE.findall(raw)}
            if not matches:
                continue
            meta = {"title": yml_path.stem, "id": "", "source": "SigmaHQ", "path": str(yml_path.relative_to(base)), "rawYaml": raw[:4000]}
            if HAS_YAML:
                parsed = yaml.safe_load(raw) or {}
                meta["title"] = str(parsed.get("title") or meta["title"])
                meta["id"] = str(parsed.get("id") or "")
            for cve in matches:
                lst = index.setdefault(cve.upper(), [])
                if len(lst) < 3:
                    lst.append(meta)
        except Exception:
            continue
    status["sigma_rules"] = {"status": "ok", "scannedFiles": scanned, "indexedCves": len(index)}
    return index


def load_pysigma_backends() -> dict:
    if not HAS_PYSIGMA:
        return {}
    out = {}
    try:
        plugins = InstalledSigmaPlugins.autodiscover()
        for name, cls in plugins.backends.items():
            nl = name.lower()
            if "crowdstrike" in nl or "logscale" in nl:
                out.setdefault("cql", cls)
            elif "kusto" in nl or "kql" in nl:
                out.setdefault("kql", cls)
            elif "sentinelone" in nl:
                out.setdefault("s1pq", cls)
    except Exception as exc:
        log(f"[WARN] pySigma autodiscover skipped: {exc}")
    return out


def render_sigma_queries(raw_yaml: str, backends: dict) -> dict:
    queries = {}
    if not backends or not HAS_PYSIGMA:
        return queries
    try:
        collection = SigmaCollection.from_yaml(raw_yaml)
    except Exception:
        return queries
    for key, cls in backends.items():
        try:
            rendered = cls().convert(collection)
            if isinstance(rendered, list):
                text = "\n".join(str(x) for x in rendered if x)
            else:
                text = str(rendered or "")
            if text.strip():
                queries[key] = text.strip()[:1500]
        except Exception:
            continue
    return queries


def title_fingerprint(title: str) -> str:
    stop = {"the", "and", "for", "with", "new", "flaw", "vulnerability", "critical", "actively", "exploited"}
    tokens = sorted({t for t in re.sub(r"[^a-z0-9\s]", " ", title.lower()).split() if len(t) > 2 and t not in stop})[:8]
    return "PRE-CVE:" + hashlib.sha256("-".join(tokens).encode("utf-8")).hexdigest()[:12]


def send_ntfy(title: str, body: str, click_url: str, priority: str = "high", tags: str = "warning") -> bool:
    topic = os.getenv("NTFY_TOPIC", "").strip()
    if not topic:
        return False
    try:
        http_bytes(
            f"https://ntfy.sh/{topic}",
            post_data=body.encode("utf-8"),
            headers={
                "Title": title[:120],
                "Priority": priority,
                "Tags": tags,
                "Click": click_url or "https://github.com/GrandpaGimli/secpulse-intel",
            },
            timeout=15,
        )
        return True
    except Exception as exc:
        log(f"[WARN] ntfy push failed: {exc}")
        return False


def main() -> None:
    dry_run = "--dry-run" in sys.argv
    os.makedirs(OTA_DIR, exist_ok=True)
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    today_date = now_dt.date()

    stack_rules, feeds, flash_rules = load_watchlist()
    state = load_json_safe(STATE_PATH, {})
    prev_kev_snap = state.get("kevSnapshot", {})
    epss_meta = state.get("epssMeta", {})
    ssvc_cache = state.get("ssvcCache", {})
    alerted_fps = state.get("alertedFingerprints", {})
    prev_epss_flat = load_json_safe(EPSS_CACHE_PATH, {})

    sources_status: dict = {}

    kev_map, kev_ok = fetch_cisa_kev(sources_status)
    euvd_map = fetch_euvd_kev(sources_status)
    vc_kev_set = fetch_vulncheck_kev(sources_status)
    vc_ia_map = fetch_vulncheck_ia(sources_status)
    rss_items = parse_feed_items(feeds, sources_status)
    tf_iocs = fetch_threatfox_iocs(sources_status)
    uh_iocs = fetch_urlhaus_iocs(sources_status)
    iocs = (tf_iocs + uh_iocs)[:50]
    sigma_index = index_sigma_rules(SIGMA_DIR, sources_status)

    if not kev_ok and not prev_kev_snap and not rss_items:
        log("[ERROR] All primary feeds failed and no fallback state exists — aborting overwrite.")
        sys.exit(1)

    # Detect KEV additions & retroactive edits against full previous snapshot
    curr_kev_snap = {cid: kev_entry_min(v) for cid, v in kev_map.items()} if kev_ok else dict(prev_kev_snap)
    kev_changed_ids: dict[str, list[str]] = {}
    if kev_ok and prev_kev_snap:
        for cid, curr_min in curr_kev_snap.items():
            old = prev_kev_snap.get(cid)
            if not old:
                kev_changed_ids[cid] = ["New CISA KEV"]
            else:
                diffs = []
                if curr_min["forensicTriage"] and not old.get("forensicTriage"):
                    diffs.append("forensicTriage flipped Yes")
                if curr_min["knownRansomware"] == "Known" and old.get("knownRansomware") != "Known":
                    diffs.append("Marked known ransomware")
                old_req = old.get("reqHash")
                if old_req is None:
                    prev_text = (old.get("requiredAction") or "").strip()
                    old_req = hashlib.sha256(prev_text.encode("utf-8")).hexdigest()[:8] if prev_text else ""
                if curr_min["reqHash"] != old_req:
                    diffs.append("requiredAction updated")
                if diffs:
                    kev_changed_ids[cid] = diffs

    clusters: dict[str, dict] = {}
    all_cves: set[str] = set()

    for item in rss_items:
        corpus = f"{item['title']} {item['summary']}"
        found_cves = sorted({m.upper() for m in CVE_RE.findall(corpus)})
        all_cves.update(found_cves)
        key = found_cves[0] if found_cves else title_fingerprint(item["title"])
        if key not in clusters:
            clusters[key] = {
                "clusterKey": key,
                "primaryCve": found_cves[0] if found_cves else None,
                "relatedCves": found_cves,
                "headline": item["title"],
                "summary": item["summary"],
                "links": [item["link"]] if item["link"] else [],
                "sources": [item["source"]],
                "publishedAt": item.get("publishedAt"),
            }
        else:
            c = clusters[key]
            if item["source"] not in c["sources"]:
                c["sources"].append(item["source"])
            if item["link"] and item["link"] not in c["links"]:
                c["links"].append(item["link"])
            c["relatedCves"] = sorted(set(c["relatedCves"]) | set(found_cves))

    # Include recent KEV entries (<=7d) AND any older KEV with material edits
    for cve_id, kev in kev_map.items():
        include = cve_id in kev_changed_ids
        if not include:
            try:
                added = datetime.strptime(kev["dateAdded"], "%Y-%m-%d").date()
                include = (today_date - added).days <= 7
            except Exception:
                include = False
        if not include:
            continue
        all_cves.add(cve_id)
        if cve_id not in clusters:
            clusters[cve_id] = {
                "clusterKey": cve_id,
                "primaryCve": cve_id,
                "relatedCves": [cve_id],
                "headline": f"{kev.get('vendorProject', '')} {kev.get('product', '')}: {kev.get('vulnerabilityName', cve_id)}",
                "summary": kev.get("shortDescription", ""),
                "links": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                "sources": ["CISA KEV"],
                "publishedAt": kev.get("dateAdded"),
            }
        elif "CISA KEV" not in clusters[cve_id]["sources"]:
            clusters[cve_id]["sources"].append("CISA KEV")

    # Fetch EPSS and retain rolling 90-day history
    curr_epss = fetch_epss_batch(sorted(all_cves), sources_status)
    merged_epss = {k: float(v) for k, v in prev_epss_flat.items()}
    cutoff_iso = (now_dt - timedelta(days=EPSS_RETENTION_DAYS)).isoformat()
    for cid, val in curr_epss.items():
        merged_epss[cid] = val
        meta = epss_meta.get(cid, {})
        last_base_dt = meta.get("baselineAt")
        need_new_base = True
        if last_base_dt:
            try:
                need_new_base = (now_dt - datetime.fromisoformat(last_base_dt)) >= timedelta(hours=24)
            except Exception:
                need_new_base = True
        if "baselineScore" not in meta or need_new_base:
            meta["baselineScore"] = prev_epss_flat.get(cid, val)
            meta["baselineAt"] = now_iso
        meta["lastSeenAt"] = now_iso
        meta["peakScore"] = max(float(meta.get("peakScore", 0.0)), val)
        epss_meta[cid] = meta

    # Prune stale EPSS entries > 90 days
    for cid in list(epss_meta.keys()):
        if epss_meta[cid].get("lastSeenAt", now_iso) < cutoff_iso:
            epss_meta.pop(cid, None)
            merged_epss.pop(cid, None)

    # Fetch SSVC selectively for KEV + top recent CVEs
    ssvc_targets = [c for c in sorted(all_cves) if c in kev_map or c in euvd_map][:MAX_SSVC_FETCH_PER_RUN * 2]
    if not dry_run:
        fetch_cisa_ssvc(ssvc_targets, ssvc_cache, now_dt, sources_status)
    else:
        sources_status["cisa_ssvc"] = {"status": "skipped_dry_run", "cachedCount": len(ssvc_cache)}

    backends = load_pysigma_backends() if sigma_index else {}
    scored_clusters = []

    for _, c in clusters.items():
        # Prefer a KEV CVE inside relatedCves as primary so secondary KEVs aren't buried
        rel_cves = sorted(set(c["relatedCves"]))
        kev_candidates = [cid for cid in rel_cves if cid in kev_map]
        if kev_candidates:
            forensic_first = [cid for cid in kev_candidates if str(kev_map[cid].get("forensicTriage", "")).lower() == "yes"]
            c["primaryCve"] = (forensic_first or kev_candidates)[0]
        c["relatedCves"] = rel_cves
        cve = c["primaryCve"]

        corpus = f"{c['headline']} {c['summary']}"
        badges, matched_tags = [], []
        stack_score = 0
        for tag, weight, regex in stack_rules:
            if regex.search(corpus):
                matched_tags.append(tag)
                stack_score += weight
                if len(badges) < 2:
                    badges.append(tag)
        score = min(stack_score, 40)

        kev = kev_map.get(cve) if cve else None
        in_cisa_kev = kev is not None or any(x in kev_map for x in rel_cves)
        in_euvd_kev = any(x in euvd_map for x in rel_cves)
        in_vc_kev = any(x in vc_kev_set for x in rel_cves)

        forensic_triage = False
        known_ransomware = "Unknown"
        required_action = ""
        due_date = None
        date_added = None
        cwes = []
        reopen_reasons: list[str] = []

        if kev:
            score += 25
            badges.append("CISA KEV")
            due_date = kev.get("dueDate")
            date_added = kev.get("dateAdded")
            cwes = kev.get("cwes", [])
            known_ransomware = kev.get("knownRansomwareCampaignUse", "Unknown")
            required_action = (kev.get("requiredAction") or "").strip()
            forensic_triage = (
                str(kev.get("forensicTriage", "")).lower() == "yes"
                or "forensic" in required_action.lower()
            )
            reopen_reasons.extend(kev_changed_ids.get(cve, []))
            if due_date:
                try:
                    days_left = (datetime.strptime(due_date, "%Y-%m-%d").date() - today_date).days
                    if days_left <= 3:
                        score += 8
                        badges.append(f"Due {due_date}")
                except Exception:
                    pass
            if forensic_triage:
                score += 10
                badges.append("Forensic Triage (BOD 26-04)")
            elif known_ransomware == "Known":
                score += 7
                badges.append("Ransomware")
        elif in_euvd_kev:
            score += 18
            badges.append("EU KEV")
        elif in_vc_kev:
            score += 15
            badges.append("VulnCheck KEV")

        ssvc_raw = ssvc_cache.get(cve, {}) if cve else {}
        ssvc = {
            "exploitation": ssvc_raw.get("exploitation", "unknown"),
            "automatable": ssvc_raw.get("automatable", "unknown"),
            "technicalImpact": ssvc_raw.get("technicalImpact", "unknown"),
        }
        ssvc_auto_total = ssvc["automatable"] == "yes" and ssvc["technicalImpact"] == "total"
        if ssvc["exploitation"] == "active" and not in_cisa_kev:
            score += 18
            badges.append("SSVC Active")
        elif ssvc_auto_total:
            score += 10
            badges.append("SSVC Auto+Total")

        epss_val = curr_epss.get(cve, prev_epss_flat.get(cve, 0.0)) if cve else 0.0
        base_val = float(epss_meta.get(cve, {}).get("baselineScore", epss_val)) if cve else 0.0
        epss_delta = round(epss_val - base_val, 4) if cve else 0.0
        bucket = epss_bucket(epss_val)
        prev_bucket = epss_meta.get(cve, {}).get("lastAlertedBucket", "none") if cve else "none"
        epss_crossed_up = bool(cve) and BUCKET_RANK[bucket] > BUCKET_RANK.get(prev_bucket, 0) and bucket in ("elevated_10", "high_50")
        if cve and epss_crossed_up:
            reopen_reasons.append(f"EPSS {base_val:.2f} -> {epss_val:.2f}")
            epss_meta.setdefault(cve, {})["lastAlertedBucket"] = bucket
        if not in_cisa_kev and epss_val >= 0.15:
            score += 15 if epss_val >= 0.50 else 8
            badges.append(f"EPSS {int(epss_val * 100)}%")
        if epss_delta >= 0.15:
            score += 6
            badges.append(f"+{int(epss_delta * 100)}% Spike")

        urgency_hits = len(URGENCY_RE.findall(corpus))
        if urgency_hits >= 2:
            score += 18
            badges.append("OOB / Active")
        elif urgency_hits == 1:
            score += 12
            badges.append("Urgent Action")

        if len(c["sources"]) > 1:
            score += min((len(c["sources"]) - 1) * 2, 6)

        # Attach VulnCheck IA links & SigmaHQ rules
        ia_links = []
        detection_rules = []
        for cid in rel_cves:
            for l in vc_ia_map.get(cid, []):
                if l not in ia_links and len(ia_links) < 5:
                    ia_links.append(l)
            for r in sigma_index.get(cid, []):
                if len(detection_rules) >= 3:
                    break
                queries = render_sigma_queries(r["rawYaml"], backends)
                detection_rules.append({**r, "queries": queries})
        has_public_poc = bool(ia_links) or ssvc["exploitation"] == "poc"

        # FIX 1: Never bury KEV, Forensic Triage, or SSVC Active/Auto+Total in noise
        is_relevant = (
            bool(matched_tags)
            or in_cisa_kev
            or in_euvd_kev
            or in_vc_kev
            or forensic_triage
            or ssvc["exploitation"] == "active"
            or ssvc_auto_total
        )

        # Priority tier & Flash vs Reading lane
        if forensic_triage:
            priority_tier = "FORENSIC_TRIAGE"
        elif in_cisa_kev:
            priority_tier = "KEV"
        elif ssvc["exploitation"] == "active" or ssvc_auto_total:
            priority_tier = "SSVC_CRITICAL"
        elif matched_tags or in_euvd_kev or in_vc_kev:
            priority_tier = "WATCHLIST"
        else:
            priority_tier = "READING_BRIEF"

        is_flash = (
            (flash_rules.get("onForensicTriage", True) and forensic_triage)
            or (flash_rules.get("onNewCisaKev", True) and in_cisa_kev)
            or (flash_rules.get("onSsvcActive", True) and ssvc["exploitation"] == "active")
            or (flash_rules.get("onSsvcAutoTotal", True) and ssvc_auto_total)
            or (bool(matched_tags) and epss_crossed_up)
            or (bool(matched_tags) and (in_euvd_kev or in_vc_kev))
        )
        alert_lane = "FLASH" if is_flash else ("STACK" if is_relevant else "READING")

        # FIX 2: Split material deltaFingerprint from non-material advisoryRevision
        req_hash = hashlib.sha256(required_action.encode("utf-8")).hexdigest()[:8] if required_action else ""
        material_obj = {
            "id": cve or c["clusterKey"],
            "cisaKev": in_cisa_kev,
            "euvdKev": in_euvd_kev,
            "vcKev": in_vc_kev,
            "forensicTriage": forensic_triage,
            "ransomware": known_ransomware,
            "reqHash": req_hash,
            "ssvc": ssvc,
            "hasPoc": has_public_poc,
            "epssBucket": bucket if bucket in ("elevated_10", "high_50") else "low",
        }
        delta_fp = hashlib.sha256(
            json.dumps(material_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]

        advisory_rev = hashlib.sha256(
            json.dumps(
                {
                    "headline": c["headline"],
                    "summary": c["summary"],
                    "links": sorted(set(c["links"]) | set(ia_links)),
                    "relatedCves": rel_cves,
                    "dueDate": due_date,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:12]

        scored_clusters.append({
            **c,
            "matchedTags": matched_tags,
            "isStackRelevant": is_relevant,
            "priorityScore": score,
            "priorityTier": priority_tier,
            "alertLane": alert_lane,
            "reasonBadges": badges,
            "inKev": in_cisa_kev,
            "inCisaKev": in_cisa_kev,
            "inEuvdKev": in_euvd_kev,
            "inVulncheckKev": in_vc_kev,
            "kevDueDate": due_date,
            "kevDateAdded": date_added,
            "kevRequiredAction": required_action,
            "knownRansomware": known_ransomware,
            "forensicTriage": forensic_triage,
            "cwes": cwes,
            "ssvc": ssvc,
            "hasPublicPoc": has_public_poc,
            "epssScore": epss_val,
            "epssDelta": epss_delta,
            "epssBucket": bucket,
            "reopenReasons": reopen_reasons,
            "iaLinks": ia_links,
            "detectionRules": detection_rules,
            "bod2604Checklist": BOD_2604_CHECKLIST if forensic_triage else [],
            "deltaFingerprint": delta_fp,
            "advisoryRevision": advisory_rev,
            "updatedAt": now_iso,
        })

    scored_clusters.sort(key=lambda x: (-x["priorityScore"], x["clusterKey"]))

    # Instant ntfy.sh pushes with first-run anti-spam seed guard
    ntfy_sent = 0
    if not dry_run and os.getenv("NTFY_TOPIC", "").strip():
        flash_items = [x for x in scored_clusters if x["alertLane"] == "FLASH"]
        if not state.get("initialized"):
            for x in flash_items:
                alerted_fps[x["clusterKey"]] = x["deltaFingerprint"]
            send_ntfy(
                "SecPulse v3 digest initialized",
                f"Tracking {len(scored_clusters)} clusters ({len(flash_items)} Flash-tier). Alerts will fire on new or escalated items only.",
                "https://github.com/GrandpaGimli/secpulse-intel",
                priority="low",
                tags="shield",
            )
            ntfy_sent = 1
        else:
            pending = [x for x in flash_items if alerted_fps.get(x["clusterKey"]) != x["deltaFingerprint"]]
            for x in pending[:MAX_NTFY_PER_RUN]:
                prio = "urgent" if x["forensicTriage"] else "high"
                tags = "rotating_light" if x["forensicTriage"] else "warning"
                why = f" ({', '.join(x['reopenReasons'])})" if x["reopenReasons"] else ""
                link = x["links"][0] if x["links"] else "https://github.com/GrandpaGimli/secpulse-intel"
                if send_ntfy(f"[{x['priorityTier']}] {x['clusterKey']}", f"{x['headline']}{why}", link, priority=prio, tags=tags):
                    ntfy_sent += 1
                alerted_fps[x["clusterKey"]] = x["deltaFingerprint"]
            if len(pending) > MAX_NTFY_PER_RUN:
                overflow = pending[MAX_NTFY_PER_RUN:]
                send_ntfy(
                    f"SecPulse: +{len(overflow)} more Flash alerts",
                    ", ".join(x["clusterKey"] for x in overflow[:15]),
                    "https://github.com/GrandpaGimli/secpulse-intel",
                    priority="high",
                    tags="warning",
                )
                for x in overflow:
                    alerted_fps[x["clusterKey"]] = x["deltaFingerprint"]

    digest_payload = {
        "schemaVersion": 2,
        "digestFormat": "v3",
        "generatedAt": now_iso,
        "stats": {
            "totalClusters": len(scored_clusters),
            "stackRelevantCount": sum(1 for x in scored_clusters if x["isStackRelevant"]),
            "filteredNoiseCount": sum(1 for x in scored_clusters if not x["isStackRelevant"]),
            "kevCount": sum(1 for x in scored_clusters if x["inCisaKev"]),
            "forensicTriageCount": sum(1 for x in scored_clusters if x["forensicTriage"]),
            "flashAlertCount": sum(1 for x in scored_clusters if x["alertLane"] == "FLASH"),
            "sigmaMatchedCount": sum(1 for x in scored_clusters if x["detectionRules"]),
        },
        "sourcesStatus": sources_status,
        "clusters": scored_clusters,
        "recentIocs": iocs,
    }

    if dry_run:
        log(f"[DRY-RUN] Clusters={len(scored_clusters)} Relevant={digest_payload['stats']['stackRelevantCount']} "
            f"KEV={digest_payload['stats']['kevCount']} Forensic={digest_payload['stats']['forensicTriageCount']} "
            f"Flash={digest_payload['stats']['flashAlertCount']} IOCs={len(iocs)}")
        log(f"[DRY-RUN] Sources: {json.dumps(sources_status)}")
        return

    raw_digest = json.dumps(digest_payload, indent=2, sort_keys=True).encode("utf-8")
    with open(DIGEST_PATH, "wb") as f:
        f.write(raw_digest)

    digest_sha = hashlib.sha256(raw_digest).hexdigest()
    sig_written = False
    priv_b64 = os.getenv("DIGEST_ED25519_PRIVKEY_B64", "").strip()
    if priv_b64 and HAS_NACL:
        sk = SigningKey(base64.b64decode(priv_b64))
        sig_b64 = base64.b64encode(sk.sign(raw_digest).signature).decode("ascii")
        with open(DIGEST_SIG_PATH, "w", encoding="utf-8") as f:
            f.write(sig_b64)
        sig_written = True
    elif priv_b64 and not HAS_NACL:
        log("[WARN] DIGEST_ED25519_PRIVKEY_B64 is set but PyNaCl is not installed; skipping .sig")

    with open(EPSS_CACHE_PATH, "w", encoding="utf-8") as f:
        json.dump(merged_epss, f, indent=2, sort_keys=True)

    new_state = {
        "initialized": True,
        "lastUpdatedAt": now_iso,
        "kevSnapshot": curr_kev_snap,
        "epssMeta": epss_meta,
        "ssvcCache": ssvc_cache,
        "alertedFingerprints": alerted_fps,
    }
    with open(STATE_PATH, "w", encoding="utf-8") as f:
        json.dump(new_state, f, indent=2, sort_keys=True)

    manifest = load_json_safe(MANIFEST_PATH, {})
    manifest["intelDigest"] = {
        "path": "ota/intel_digest.json",
        "sigPath": "ota/intel_digest.json.sig" if sig_written else None,
        "sha256": digest_sha,
        "generatedAt": now_iso,
        "clusterCount": len(scored_clusters),
        "digestFormat": "v3",
    }
    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    log(f"[OK] Built v3 digest: {len(scored_clusters)} clusters | signed={sig_written} | ntfy={ntfy_sent} | SHA-256={digest_sha[:12]}...")


if __name__ == "__main__":
    main()
