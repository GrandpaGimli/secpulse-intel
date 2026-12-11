#!/usr/bin/env python3
import hashlib
import json
import os
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

OTA_DIR = "ota"
DIGEST_PATH = os.path.join(OTA_DIR, "intel_digest.json")
MANIFEST_PATH = os.path.join(OTA_DIR, "kb_manifest.json")
EPSS_CACHE_PATH = os.path.join(OTA_DIR, "epss_history.json")

RSS_FEEDS = [
    ("MSRC", "https://api.msrc.microsoft.com/update-guide/rss"),
    ("CISA Alerts", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed_full.xml"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("Zero Day Initiative", "https://www.zerodayinitiative.com/rss/published/"),
]

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"

STACK_RULES = [
    ("Windows / IIS", 25, re.compile(r"\b(windows server|windows 1[01]|\biis\b|http\.sys|w3wp|msrc|kb5\d{6})\b", re.I)),
    (".NET / ASP.NET", 25, re.compile(r"\b(\.net framework|asp\.net|machinekey|viewstate)\b", re.I)),
    ("M365 / Entra", 25, re.compile(r"\b(microsoft 365|entra id|active directory|intune|purview|exchange|sharepoint|azure|api management)\b", re.I)),
    ("Infra / Remote", 22, re.compile(r"\b(hyper-v|\brdp\b|\bvpn\b|powershell)\b", re.I)),
    ("RMM / PSA", 25, re.compile(r"\b(n-able|screenconnect|connectwise|halopsa|\brmm\b)\b", re.I)),
    ("EDR / Endpoint", 22, re.compile(r"\b(sentinelone|crowdstrike|falcon|defender for endpoint|bitdefender)\b", re.I)),
    ("Perimeter", 18, re.compile(r"\b(fortinet|fortigate|fortios|fortimanager|fortianalyzer|palo alto|pan-os|cisco|secure email)\b", re.I)),
]

URGENCY_RE = re.compile(
    r"\b(out-of-band|oob\b|zero-day|0-day|actively exploited|in the wild|no patch|unpatched|workaround|mitigation|machinekey|emergency)\b",
    re.I,
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.I)


def http_get_json(url: str, post_data=None):
    headers = {"User-Agent": "SecPulse-Intel-Aggregator/2.0", "Accept": "application/json"}
    data = json.dumps(post_data).encode("utf-8") if post_data else None
    if data:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def http_get_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "SecPulse-Intel-Aggregator/2.0"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        return resp.read().decode("utf-8", errors="replace")


def fetch_kev() -> dict:
    try:
        raw = http_get_json(CISA_KEV_URL)
        return {v["cveID"].upper(): v for v in raw.get("vulnerabilities", []) if "cveID" in v}
    except Exception as exc:
        print(f"[WARN] KEV fetch failed: {exc}")
        return {}


def fetch_epss_batch(cves: list[str]) -> dict[str, float]:
    scores = {}
    for i in range(0, len(cves), 80):
        chunk = ",".join(cves[i : i + 80])
        try:
            res = http_get_json(FIRST_EPSS_URL.format(cves=chunk))
            for row in res.get("data", []):
                scores[row["cve"].upper()] = float(row.get("epss", 0.0))
        except Exception as exc:
            print(f"[WARN] EPSS chunk failed: {exc}")
    return scores


def fetch_threatfox_iocs() -> list[dict]:
    try:
        res = http_get_json(THREATFOX_URL, post_data={"query": "get_iocs", "days": 2})
        return [
            {
                "ioc": item.get("ioc", ""),
                "type": item.get("ioc_type", ""),
                "malware": item.get("malware_printable", ""),
                "confidence": item.get("confidence_level", 0),
                "first_seen": item.get("first_seen", ""),
            }
            for item in (res.get("data") or [])[:40]
        ]
    except Exception as exc:
        print(f"[WARN] ThreatFox fetch failed: {exc}")
        return []


def parse_rss_items() -> list[dict]:
    items = []
    for source_name, url in RSS_FEEDS:
        try:
            root = ET.fromstring(http_get_text(url))
            for node in root.findall(".//item")[:25]:
                title = (node.findtext("title") or "").strip()
                link = (node.findtext("link") or "").strip()
                desc = re.sub(r"<[^>]+>", " ", node.findtext("description") or "")
                desc = re.sub(r"\s+", " ", desc).strip()[:600]
                if title:
                    items.append({"source": source_name, "title": title, "link": link, "summary": desc})
        except Exception as exc:
            print(f"[WARN] RSS {source_name} failed: {exc}")
    return items


def fingerprint(title: str) -> str:
    stop = {"the", "and", "for", "with", "new", "flaw", "vulnerability", "critical", "actively", "exploited"}
    tokens = sorted({t for t in re.sub(r"[^a-z0-9\s]", " ", title.lower()).split() if len(t) > 2 and t not in stop})[:8]
    return "PRE-CVE:" + hashlib.sha256("-".join(tokens).encode()).hexdigest()[:12]


def main():
    os.makedirs(OTA_DIR, exist_ok=True)
    now_iso = datetime.now(timezone.utc).isoformat()
    today_date = datetime.now(timezone.utc).date()

    kev_map = fetch_kev()
    rss_items = parse_rss_items()
    iocs = fetch_threatfox_iocs()

    clusters: dict[str, dict] = {}
    all_cves = set()

    for item in rss_items:
        corpus = f"{item['title']} {item['summary']}"
        found_cves = sorted({m.upper() for m in CVE_RE.findall(corpus)})
        all_cves.update(found_cves)
        key = found_cves[0] if found_cves else fingerprint(item["title"])

        if key not in clusters:
            clusters[key] = {
                "clusterKey": key,
                "primaryCve": found_cves[0] if found_cves else None,
                "relatedCves": found_cves,
                "headline": item["title"],
                "summary": item["summary"],
                "links": [item["link"]] if item["link"] else [],
                "sources": [item["source"]],
            }
        else:
            c = clusters[key]
            if item["source"] not in c["sources"]:
                c["sources"].append(item["source"])
            if item["link"] and item["link"] not in c["links"]:
                c["links"].append(item["link"])
            c["relatedCves"] = sorted(set(c["relatedCves"]) | set(found_cves))

    for cve_id, kev in kev_map.items():
        try:
            added = datetime.strptime(kev["dateAdded"], "%Y-%m-%d").date()
            if (today_date - added).days <= 5:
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
                    }
                elif "CISA KEV" not in clusters[cve_id]["sources"]:
                    clusters[cve_id]["sources"].append("CISA KEV")
        except Exception:
            pass

    prev_epss = {}
    if os.path.exists(EPSS_CACHE_PATH):
        try:
            prev_epss = json.load(open(EPSS_CACHE_PATH, "r", encoding="utf-8"))
        except Exception:
            prev_epss = {}

    curr_epss = fetch_epss_batch(sorted(all_cves))
    scored_clusters = []

    for key, c in clusters.items():
        corpus = f"{c['headline']} {c['summary']}"
        badges, matched_tags = [], []
        stack_score = 0

        for tag, weight, regex in STACK_RULES:
            if regex.search(corpus):
                matched_tags.append(tag)
                stack_score += weight
                if len(badges) < 2:
                    badges.append(tag)
        score = min(stack_score, 40)

        cve = c["primaryCve"]
        kev = kev_map.get(cve) if cve else None
        forensic_triage = False
        due_date = None
        cwes = []

        if kev:
            score += 25
            badges.append("CISA KEV")
            due_date = kev.get("dueDate")
            cwes = kev.get("cwes", [])
            forensic_triage = (
                str(kev.get("forensicTriage", "")).lower() == "yes"
                or "machinekey" in corpus.lower()
                or "forensic" in kev.get("requiredAction", "").lower()
            )
            if due_date:
                days_left = (datetime.strptime(due_date, "%Y-%m-%d").date() - today_date).days
                if days_left <= 3:
                    score += 8
                    badges.append(f"Due {due_date}")
            if kev.get("knownRansomwareCampaignUse") == "Known" or forensic_triage:
                score += 7
                badges.append("Forensic Triage" if forensic_triage else "Ransomware")

        epss_val = curr_epss.get(cve, 0.0) if cve else 0.0
        epss_delta = round(epss_val - prev_epss.get(cve, epss_val), 4) if cve else 0.0
        if not kev and epss_val >= 0.15:
            score += 15 if epss_val >= 0.50 else 8
            badges.append(f"EPSS {int(epss_val * 100)}%")
        if epss_delta >= 0.15:
            score += 6
            badges.append(f"+{int(epss_delta * 100)}% Spike")

        urgency_hits = len(URGENCY_RE.findall(corpus))
        if urgency_hits >= 2:
            score += 20
            badges.append("OOB / Active")
        elif urgency_hits == 1:
            score += 14
            badges.append("Urgent Action")

        if len(c["sources"]) > 1:
            score += min((len(c["sources"]) - 1) * 2, 6)

        is_relevant = bool(matched_tags) or (kev is not None and kev.get("knownRansomwareCampaignUse") == "Known")
        delta_fp = hashlib.sha256(
            f"{cve}|{forensic_triage}|{due_date}|{','.join(sorted(c['relatedCves']))}|{'machinekey' in corpus.lower()}".encode()
        ).hexdigest()[:16]

        scored_clusters.append({
            **c,
            "matchedTags": matched_tags,
            "isStackRelevant": is_relevant,
            "priorityScore": score,
            "reasonBadges": badges,
            "inKev": kev is not None,
            "kevDueDate": due_date,
            "forensicTriage": forensic_triage,
            "cwes": cwes,
            "epssScore": epss_val,
            "epssDelta": epss_delta,
            "deltaFingerprint": delta_fp,
            "updatedAt": now_iso,
        })

    scored_clusters.sort(key=lambda x: (-x["priorityScore"], x["clusterKey"]))

    digest_payload = {
        "schemaVersion": 2,
        "generatedAt": now_iso,
        "stats": {
            "totalClusters": len(scored_clusters),
            "stackRelevantCount": sum(1 for x in scored_clusters if x["isStackRelevant"]),
            "filteredNoiseCount": sum(1 for x in scored_clusters if not x["isStackRelevant"]),
        },
        "clusters": scored_clusters,
        "recentIocs": iocs,
    }

    with open(DIGEST_PATH, "w", encoding="utf-8") as f:
        json.dump(digest_payload, f, indent=2)
    with open(EPSS_CACHE_PATH, "w", encoding="utf-8") as f:
        json.dump(curr_epss, f, indent=2)

    digest_sha = hashlib.sha256(open(DIGEST_PATH, "rb").read()).hexdigest()
    manifest = json.load(open(MANIFEST_PATH, "r", encoding="utf-8")) if os.path.exists(MANIFEST_PATH) else {}
    manifest["intelDigest"] = {
        "path": "ota/intel_digest.json",
        "sha256": digest_sha,
        "generatedAt": now_iso,
        "clusterCount": len(scored_clusters),
    }
    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"[OK] Built digest with {len(scored_clusters)} clusters (SHA-256: {digest_sha[:12]}...)")


if __name__ == "__main__":
    main()
