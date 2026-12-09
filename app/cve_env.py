"""Environment relevance (IT / OT-ICS / IoT / cloud), 0-100 per CVE and per article; relevant means >= 50.

A heuristic from public signals, so every score can be explained:

* **OT / ICS** - the CVE is in a CISA ICS advisory (95; medical-device advisories 80), or an industrial vendor
  (Siemens, Schneider Electric, Rockwell Automation, ...) with industrial words (85) or as the only kind of vendor
  listed (70; next to other vendors 40 - NVD lists Siemens among the vendors of many Linux flaws), industrial words
  such as PLC, SCADA, HMI, Modbus, DNP3, IEC 61850 (65), or a CNA that only publishes ICS records (60).
* **IoT** - consumer / embedded device makers (D-Link, TP-Link, Hikvision, ...) with device words (85) or alone
  (70), device words such as router, IP camera, NVR, smart home (60), a hardware CPE (``cpe:2.3:h``) without an
  OT signal (55).
* **Cloud** - cloud-native vendors and projects (AWS, Kubernetes, Docker, HashiCorp, ...) with cloud words (85)
  or alone (70), cloud words such as Kubernetes, Azure, S3 bucket, multi-tenant (60); the word "cloud" alone (40) is
  not enough.
* **IT** - IT words (Windows, WordPress plugin, web application, SQL, VPN, ...) (80), a product from a vendor that
  isn't only an OT / IoT maker (75), no signal at all (50). For an OT / IoT flaw: 75 when other vendors' products are
  affected too, 50 with IT words, else 25.

Articles: the highest score of the CVEs they name (when they name at most 10), and the same words in the title
(stronger) or opening lines; an article in one of the "OT/ICS: ..." collections counts as OT (75). An article with no
OT / IoT / cloud signal counts as IT (50).
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Iterable

from app.db import placeholders

ENVS = ("it", "ot", "iot", "cloud")
RELEVANT = 50
OT_COLLECTION = 75   # an article in one of the "OT/ICS: ..." collections


def _rx(words: Iterable[str]) -> re.Pattern:
    """Whole words, case-insensitive - except short acronyms (PLC, DCS, HMI), which must be upper case ("DCs" are domain
    controllers, not distributed control systems)."""
    def one(w: str) -> str:
        return f"(?-i:{re.escape(w)})" if re.fullmatch(r"[A-Z0-9/\-]{2,6}s?", w) else re.escape(w)

    return re.compile(r"(?<![\w-])(?:" + "|".join(one(w) for w in sorted(words, key=len, reverse=True)) + r")(?![\w-])", re.I)


OT_VENDORS = {
    "siemens", "schneiderelectric", "schneider", "rockwellautomation", "rockwell", "abb", "honeywell", "emerson",
    "gevernova", "gegridsolutions", "gedigital", "mitsubishielectric", "yokogawa", "omron", "moxa", "hitachienergy",
    "deltaelectronics", "phoenixcontact", "wago", "beckhoff", "advantech", "aveva", "inductiveautomation", "kepware",
    "codesys", "3ssmartsoftwaresolutions", "festo", "pilz", "sick", "danfoss", "johnsoncontrols", "tridium", "weidmueller",
    "weidmuller", "redlion", "opto22", "unitronics", "fujielectric", "keyence", "lenze", "endresshauser",
    "pepperlfuchs", "hmsnetworks", "ewon", "hirschmann", "belden", "iconics", "cimon", "kuka", "fanuc", "yaskawa",
    "valmet", "eaton", "socomec", "nidec", "schweitzerengineeringlaboratories", "selinc", "trane", "carrier",
    "automatedlogic", "distechcontrols", "sauter", "kieback", "bachmann", "brautomation",
    "progea", "ecava", "sielco", "secomea", "ovarro", "elspec", "kunbus", "softing", "matrikon",
    "prosoft", "prosofttechnology", "westermo", "ruggedcom", "turck", "ifm", "ifmelectronic", "bosch_rexroth", "boschrexroth",
}
OT_CNAS = {"icscert", "siemens", "schneider", "abb", "honeywell", "mitsubishi", "rockwell", "certvde", "yokogawa",
           "moxa", "deltaelectronics", "hitachienergy", "phoenixcontact", "wago", "emerson", "omron"}
OT_STRONG = _rx(["PLC", "PLCs", "SCADA", "HMI", "HMIs", "DCS", "RTU", "RTUs", "Modbus", "DNP3", "IEC 61850", "IEC 60870-5-104",
                 "IEC 104", "PROFINET", "PROFIBUS", "EtherNet/IP", "BACnet", "OPC UA", "OPC-UA", "OPC DA", "historian",
                 "programmable logic controller", "programmable logic controllers", "industrial control system",
                 "industrial control systems", "ICS/SCADA", "safety instrumented", "engineering workstation",
                 "distributed control system", "building automation", "building management system", "SIMATIC", "TIA Portal",
                 "WinCC", "S7-1200", "S7-1500", "ControlLogix", "CompactLogix", "FactoryTalk", "Modicon", "EcoStruxure",
                 "Triconex", "operational technology", "OT network", "OT networks", "ICS environment", "ICS environments",
                 "ICS device", "ICS devices", "ICS networks", "IIoT", "industrial IoT",
                 "substation", "power grid", "water utility", "water utilities", "wastewater", "pipeline operator"])
OT_WEAK = _rx(["industrial", "controller", "controllers", "automation", "manufacturing", "critical infrastructure"])
IOT_VENDORS = {
    "dlink", "tplink", "netgear", "zyxel", "tenda", "totolink", "hikvision", "dahua", "linksys", "ubiquiti", "ui",
    "mikrotik", "synology", "qnap", "wavlink", "draytek", "axiscommunications", "axis", "reolink", "foscam", "ruijie",
    "ruijienetworks", "edimax", "buffalo", "belkin", "tuya", "ezviz", "uniview", "hanwhavision", "hanwha", "vivotek",
    "milesight", "teltonika", "sierrawireless", "digiinternational", "zte", "fiberhome", "fourfaith", "cambiumnetworks",
    "grandstream", "yealink", "netis", "utt", "comfast", "tendacn", "trendnet", "actiontec", "sagemcom", "technicolor",
    "arris", "huaweidevice", "xiaomi", "wyze", "ring", "eufy", "anker", "ecovacs", "roku", "amcrest", "lorex", "swann",
    "zkteco", "geovision", "avtech", "jvc", "optilink", "lbtech", "dcn", "h3c", "sonicwallsma",
}
IOT_STRONG = _rx(["IoT", "internet of things", "IP camera", "IP cameras", "network camera", "security camera", "CCTV", "NVR",
                  "NVRs", "digital video recorder", "network video recorder", "home router", "home routers", "SOHO router",
                  "SOHO routers", "wireless router", "wireless routers", "Wi-Fi router", "broadband router", "4G router",
                  "LTE router", "5G router", "edge router", "access point",
                  "Wi-Fi extender", "range extender", "mesh Wi-Fi", "smart home", "smart plug", "smart TV", "set-top box",
                  "doorbell", "baby monitor", "thermostat", "smart lock", "wearable", "GPON", "ONT", "CPE device", "modem",
                  "NAS", "NAS devices", "embedded device", "embedded devices", "firmware image", "botnet", "Mirai"])
CLOUD_VENDORS = {
    "amazon", "aws", "amazonwebservices", "kubernetes", "docker", "hashicorp", "cloudflare", "salesforce", "snowflake",
    "openstack", "rancher", "istio", "envoyproxy", "argoproj", "helm", "cncf", "linuxfoundation_k8s", "digitalocean",
    "heroku", "vercel", "netlify", "supabase", "okta", "auth0", "datadog", "terraform", "containerd", "podman",
    "kubevirt", "knative", "fluxcd", "harbor", "goharbor", "minio", "crossplane", "kyverno", "falco", "cilium", "portainer",
}
CLOUD_STRONG = _rx(["Kubernetes", "k8s", "kubelet", "container escape", "Docker", "AWS", "Amazon Web Services", "Azure",
                    "Entra ID", "Google Cloud", "GCP", "S3 bucket", "S3 buckets", "Lambda function", "serverless", "SaaS",
                    "multi-tenant", "tenant isolation", "cross-tenant", "IAM role", "IAM roles", "Terraform", "Helm chart",
                    "OpenShift", "EC2", "EKS", "AKS", "GKE", "cloud function", "cloud functions", "cloud tenant",
                    "cloud environment", "cloud environments", "cloud infrastructure", "Microsoft 365", "Office 365"])
CLOUD_WEAK = _rx(["cloud"])
IT_WORDS = _rx(["Windows", "Linux kernel", "macOS", "Microsoft Office", "Exchange Server", "SharePoint", "Active Directory",
                "browser", "Chrome", "Firefox", "Safari", "WordPress", "plugin", "web application", "SQL injection",
                "cross-site scripting", "XSS", "PHP", "Java", "Apache", "nginx", "VPN", "firewall", "email", "database",
                "server", "endpoint", "laptop", "workstation", "ransomware", "phishing", "npm", "PyPI", "library",
                "Android", "iOS", "iPhone", "Ivanti", "Fortinet", "FortiGate", "Citrix", "VMware", "ESXi", "Oracle"])


def _clip(v: float) -> int:
    return max(0, min(100, int(round(v))))


def score(text: str, vendors: set[str], cpe_parts: Iterable[str] = (), assigner: str = "", ics_advisory: str = "") -> dict[str, int]:
    """{it, ot, iot, cloud} for one CVE (or any text with vendor keys)."""
    text = text or ""
    parts = set(cpe_parts or ())
    v_ot, v_iot, v_cloud = bool(vendors & OT_VENDORS), bool(vendors & IOT_VENDORS), bool(vendors & CLOUD_VENDORS)
    # a maker counts on its own only when every listed vendor is of that kind: NVD lists e.g. Siemens or Amazon among
    # the many vendors of a Linux kernel flaw, which doesn't make the flaw an OT or cloud one
    only_ot, only_iot, only_cloud = v_ot and not vendors - OT_VENDORS, v_iot and not vendors - IOT_VENDORS, v_cloud and not vendors - CLOUD_VENDORS
    k_ot, k_ot_weak = bool(OT_STRONG.search(text)), bool(OT_WEAK.search(text))
    k_iot, k_cloud, k_cloud_weak = bool(IOT_STRONG.search(text)), bool(CLOUD_STRONG.search(text)), bool(CLOUD_WEAK.search(text))
    ot = max(95 if ics_advisory == "ics" else 0, 80 if ics_advisory == "medical" else 0,
             85 if (only_ot and (k_ot or k_ot_weak)) or (v_ot and k_ot) else 0, 70 if only_ot else 0, 40 if v_ot else 0, 65 if k_ot else 0,
             60 if (assigner or "").lower().replace("-", "").replace("_", "") in OT_CNAS else 0)
    iot = max(85 if v_iot and k_iot else 0, 70 if only_iot else 0, 40 if v_iot else 0, 60 if k_iot else 0,
              55 if "h" in parts and ot < RELEVANT else 0, 70 if ics_advisory == "medical" else 0)
    cloud = max(85 if (only_cloud and (k_cloud or k_cloud_weak)) or (v_cloud and k_cloud) else 0, 70 if only_cloud else 0, 40 if v_cloud else 0,
                60 if k_cloud else 0, 40 if k_cloud_weak else 0)
    other_vendor = bool(vendors - OT_VENDORS - IOT_VENDORS)
    it_words = bool(IT_WORDS.search(text))
    if ot >= RELEVANT or iot >= RELEVANT:
        it = 75 if other_vendor else 50 if it_words else 25   # a device / plant flaw: IT only through its other products
    elif it_words:
        it = 80
    elif other_vendor:
        it = 75
    else:
        it = 50
    return {"it": _clip(it), "ot": _clip(ot), "iot": _clip(iot), "cloud": _clip(cloud)}


def score_cves(db: sqlite3.Connection, ids: list[str], cpe_parts: dict[str, list[str]] | None = None) -> int:
    """(Re)score these CVEs and store env_it / env_ot / env_iot / env_cloud."""
    done = 0
    cpe_parts = cpe_parts or {}
    for start in range(0, len(ids), 500):
        chunk = ids[start : start + 500]
        ph = placeholders(len(chunk))
        rows = db.execute(f"SELECT id, description, title, assigner FROM cves WHERE id IN ({ph})", chunk).fetchall()  # nosec B608
        vendors: dict[str, set[str]] = {}
        for r in db.execute(f"SELECT cve_id, vendor_key FROM cve_products WHERE cve_id IN ({ph})", chunk):  # nosec B608
            vendors.setdefault(r[0], set()).add(r[1])
        adv: dict[str, str] = {}
        for r in db.execute(f"SELECT c.cve_id, a.id FROM advisory_cves c JOIN advisories a ON a.id = c.advisory_id "  # nosec B608
                            f"WHERE a.kind = 'ics' AND c.cve_id IN ({ph})", chunk):
            adv[r[0]] = "medical" if r[1].upper().startswith("ICSMA") and adv.get(r[0]) != "ics" else "ics"
        out = []
        for r in rows:
            s = score(f"{r['title'] or ''}. {r['description'] or ''}", vendors.get(r["id"], set()), cpe_parts.get(r["id"], ()),
                      r["assigner"] or "", adv.get(r["id"], ""))
            out.append((s["it"], s["ot"], s["iot"], s["cloud"], r["id"]))
        db.executemany("UPDATE cves SET env_it = ?, env_ot = ?, env_iot = ?, env_cloud = ? WHERE id = ?", out)
        done += len(out)
    return done


def rescore_all(batch: int = 2000) -> int:
    """Every CVE, in short transactions (after the env rules or the advisories change)."""
    from app.db import get_db

    with get_db() as db:
        ids = [r[0] for r in db.execute("SELECT id FROM cves")]
    for start in range(0, len(ids), batch):
        with get_db() as db:
            score_cves(db, ids[start : start + batch])
    return len(ids)


# ------------------------------------------------------------------ articles
def article_score(title: str, opening: str, cve_envs: list[dict[str, int]]) -> dict[str, int]:
    t, o = title or "", opening or ""
    best = {e: max([c.get(e, 0) for c in cve_envs] or [0]) for e in ENVS} if 0 < len(cve_envs) <= 10 else {e: 0 for e in ENVS}
    words_t = score(t, set())
    words_o = score(o, set())
    out = {}
    for e in ("ot", "iot", "cloud"):
        title_hit = words_t[e] >= 60
        open_hit = words_o[e] >= 60
        out[e] = max(best[e], 80 if title_hit else 0, 65 if open_hit else 0)
    it_words = bool(IT_WORDS.search(t)) or bool(IT_WORDS.search(o))
    out["it"] = max(best["it"], 70 if it_words else 0, 50 if max(out["ot"], out["iot"], out["cloud"]) < RELEVANT else 0)
    return {e: _clip(v) for e, v in out.items()}


def score_articles(db: sqlite3.Connection, article_ids: list[int]) -> int:
    done = 0
    for start in range(0, len(article_ids), 500):
        chunk = article_ids[start : start + 500]
        ph = placeholders(len(chunk))
        rows = db.execute(f"SELECT id, title, substr(COALESCE(text_content, ''), 1, 600) AS lead FROM articles WHERE id IN ({ph})",  # nosec B608
                          chunk).fetchall()
        envs: dict[int, list[dict[str, int]]] = {}
        for r in db.execute(f"SELECT ac.article_id, c.env_it, c.env_ot, c.env_iot, c.env_cloud FROM article_cves ac "  # nosec B608
                            f"JOIN cves c ON c.id = ac.cve_id WHERE ac.article_id IN ({ph})", chunk):
            envs.setdefault(r[0], []).append({"it": r[1], "ot": r[2], "iot": r[3], "cloud": r[4]})
        in_ot = {r[0] for r in db.execute(f"SELECT x.article_id FROM article_tags x JOIN tags t ON t.id = x.tag_id "  # nosec B608
                                          f"WHERE t.name LIKE 'OT/ICS: %' AND x.article_id IN ({ph})", chunk)}
        db.execute(f"DELETE FROM article_env WHERE article_id IN ({ph})", chunk)  # nosec B608
        out = []
        for r in rows:
            s = article_score(r["title"] or "", r["lead"] or "", envs.get(r["id"], []))
            if r["id"] in in_ot:  # filed in one of the OT / ICS collections (keyword rules on OT terms)
                s["ot"] = max(s["ot"], OT_COLLECTION)
                if max(s["iot"], s["cloud"]) < RELEVANT and s["it"] == RELEVANT:
                    s["it"] = 0
            out += [(r["id"], e, v) for e, v in s.items() if v > 0]
        db.executemany("INSERT OR REPLACE INTO article_env (article_id, env, score) VALUES (?, ?, ?)", out)
        done += len(rows)
    return done


def explain(db: sqlite3.Connection, cve_id: str) -> dict:
    """Why a CVE got its scores (shown in the CVE details)."""
    row = db.execute("SELECT description, title, assigner FROM cves WHERE id = ?", (cve_id,)).fetchone()
    if row is None:
        return {}
    text = f"{row['title'] or ''}. {row['description'] or ''}"
    vendors = {r[0] for r in db.execute("SELECT vendor_key FROM cve_products WHERE cve_id = ?", (cve_id,))}
    adv = [r[0] for r in db.execute("SELECT a.id FROM advisory_cves c JOIN advisories a ON a.id = c.advisory_id "
                                     "WHERE c.cve_id = ? AND a.kind = 'ics'", (cve_id,))]
    return {"ot_vendors": sorted(vendors & OT_VENDORS), "iot_vendors": sorted(vendors & IOT_VENDORS),
            "cloud_vendors": sorted(vendors & CLOUD_VENDORS), "ics_advisories": adv,
            "ot_words": sorted({m.group(0) for m in OT_STRONG.finditer(text)})[:8],
            "iot_words": sorted({m.group(0) for m in IOT_STRONG.finditer(text)})[:8],
            "cloud_words": sorted({m.group(0) for m in CLOUD_STRONG.finditer(text)})[:8],
            "it_words": sorted({m.group(0) for m in IT_WORDS.finditer(text)})[:8]}


def to_json(scores: dict[str, int]) -> str:
    return json.dumps({e: scores.get(e, 0) for e in ENVS})
