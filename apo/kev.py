#!/usr/bin/env python3
"""
kev.py — KEV-first vulnerability prioritizer engine, vendored into apo v0.5.0

What it does
------------
The engine behind four of apo's seven commands (scan/audit, enrich,
ssvc, and the legacy prioritize mode). One shared engine (parsers +
CISA KEV + FIRST EPSS + Metasploit-module data):

  prioritize   Rank scanner output (Nessus CSV, OpenVAS CSV, Nmap XML) by
               what attackers actually exploit. (The original v0.2 mode;
               calling this module with --input/--format and no
               subcommand still runs this mode, unchanged.)
  ssvc         CISA SSVC v2.0 decision-tree prioritisation with a hashed,
               reproducible snapshot and an audit trail (DORA / PCI /
               BOD 19-02 evidence).
  enrich       Enrich DefectDojo CE / OpenVAS CE findings with KEV + EPSS +
               Metasploit data and export in DefectDojo-compatible import
               format (CSV / JSON). DefectDojo CE does not look KEV/EPSS
               up (Pro-only); Greenbone puts EPSS in the Enterprise feed
               only — this mode fills exactly that gap.
  audit        Small-network / MSP audit from an Nmap XML (-oX, -sV):
               exposed services, outdated service versions and
               default-credential exposure flags, in plain English, with
               multi-client visit tracking. The multi-client report that
               used to be a separate `report` subcommand is folded into
               the audit report in v0.5 (there is no `report` command).

Ranking (CISA BOD 26-04 style, risk-based patching)
---------------------------------------------------
  P1  FIX NOW   — in CISA KEV (exploited in the wild). Ordered by KEV due
                  date (earliest first), then EPSS.
  NOTE (v0.5): CVSS never decides a priority in this tool. Tiers are
  KEV first, then EPSS. CVSS is still parsed from raw scanner input
  (it lives on the Finding object) but is never shown and never
  used for ranking.
  P2  FIX SOON  — not in KEV, but EPSS >= 0.50 (high probability of
                  exploitation in the next 30 days). Ordered by EPSS.
  P3  FIX NEXT  — EPSS >= 0.10. Ordered by EPSS.
  P4  TRACK     — everything else. Ordered by EPSS.

Priority score (shown in output, for transparency):
  score = 100 if in KEV else 0  +  EPSS * 10
  (EPSS missing -> 0.0)

Offline use
-----------
By default the tool uses the LOCAL cache files in data/ and never touches
the network:
  data/kev.json         — KEV catalog snapshot (bundled, refresh with --refresh)
  data/epss-cache.json  — EPSS values fetched earlier (grows as you use it)
  data/msf-modules.json — Metasploit module map, generated from the public
                          Metasploit module metadata (see below)

  python3 -m apo.kev --input samples/nessus-sample.csv --format nessus
  python3 -m apo.kev --input samples/nessus-sample.csv --format nessus --offline

Online refresh (needs internet, free, no keys):
  python3 -m apo.kev --input samples/nessus-sample.csv --format nessus --refresh
  -> downloads the latest KEV JSON and fetches EPSS for every CVE in the input,
     then saves both caches for later offline runs.

Only the Python standard library is used. No pip install needed.
Python 3.8+.

Safety: this tool READS scanner / Nmap output files. It never scans
anything itself and never attempts logins or credentials. Only ever run
scanners on systems you own or have written permission to test.
"""

import argparse
import csv
import hashlib
import html
import json
import re
import shutil
import sys
import textwrap
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

VERSION = "0.5.0"

# The unified apo CLI sets BASE_DIR to the merged project root so the
# engine reads data/ (kev.json, epss-cache.json, msf-modules.json,
# service-risks.json, clients.json) from there. When None, the engine
# falls back to the directory holding this file.
BASE_DIR = None
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
MSF_META_URL = ("https://github.com/rapid7/metasploit-framework/blob/master/"
                "db/modules_metadata_base.json")

# ---------------------------------------------------------------------------
# Metasploit-module lookup (v0.2, data-driven).
# data/msf-modules.json is generated from the PUBLIC Metasploit module
# metadata (rapid7/metasploit-framework, db/modules_metadata_base.json) by
# scripts/extract-msf-modules.py. It covers 3,234 CVEs (generated 2026-12-09
# from 7,290 modules). For each CVE it shows the highest-ranked exploit
# module in the framework that references it (rank 600=excellent ...
# 100=manual, ties broken alphabetically), falling back to the best
# auxiliary module when no exploit module references the CVE.
# A listed module means the framework SHIPS a module referencing that CVE —
# it does NOT guarantee the module works against any particular target, and
# the mapping can go stale as the framework changes. A CVE with no entry
# here simply has no module in the framework: the tool shows "-" and never
# invents one.
# If the data file is missing or unreadable, a small built-in fallback map
# of 8 famous CVEs is used instead, so the single file still works alone.
# ---------------------------------------------------------------------------
MSF_FALLBACK = {
    "CVE-2017-0144": "exploit/windows/smb/ms17_010_eternalblue",
    "CVE-2019-0708": "exploit/windows/rdp/cve_2019_0708_bluekeep_rce",
    "CVE-2020-1472": "auxiliary/admin/dcerpc/cve_2020_1472_zerologon",
    "CVE-2021-44228": "exploit/multi/http/log4shell_header_injection",
    "CVE-2021-34527": "exploit/windows/dcerpc/cve_2021_1675_printnightmare",
    "CVE-2021-1675": "exploit/windows/dcerpc/cve_2021_1675_printnightmare",
    "CVE-2022-22965": "exploit/multi/http/spring4shell",
    "CVE-2019-19781": "exploit/windows/http/citrix_dir_traversal_rce",
}


def load_msf_modules(path):
    """Load the CVE -> Metasploit module map. Returns {CVE: module-path}."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        modules = data.get("modules", {}) if isinstance(data, dict) else {}
        if not isinstance(modules, dict):
            return {}
        out = {}
        for cve, entry in modules.items():
            if isinstance(entry, dict) and entry.get("module"):
                out[str(cve).upper()] = str(entry["module"])
            elif isinstance(entry, str):
                out[str(cve).upper()] = entry
        return out
    except (OSError, json.JSONDecodeError, AttributeError):
        return {}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Ranking thresholds (documented, changeable in one place)
EPSS_P2_THRESHOLD = 0.50   # P2: not KEV but EPSS >= this
EPSS_P3_THRESHOLD = 0.10   # P3: EPSS >= this (v0.5: no CVSS condition)


@dataclass
class Finding:
    cve: str                 # "CVE-2021-44228" or "" when the scanner found no CVE
    title: str               # plugin / NVT / service name from the scanner
    host: str
    port: str = ""
    service: str = ""
    cvss: float = 0.0        # scanner-reported CVSS (0.0 = not reported)
    source: str = ""         # nessus / openvas / nmap
    # enrichment (filled in later)
    kev: dict = field(default_factory=dict)   # {} when not in KEV
    epss: float = 0.0        # 0.0 when unknown — see epss_known below
    epss_known: bool = False  # True only when the value came from the cache/API
    epss_date: str = ""
    msf_module: str = ""
    tier: str = ""
    score: float = 0.0

    @property
    def in_kev(self) -> bool:
        return bool(self.kev)

    @property
    def kev_due(self) -> str:
        return self.kev.get("dueDate", "") if self.kev else ""


# ---------------------------------------------------------------------------
# Input parsers
# ---------------------------------------------------------------------------

def parse_nessus_csv(path):
    """Nessus 'Download CSV' export.

    Expected columns (Nessus standard export): Plugin ID, CVE, CVSS, Risk,
    Host, Protocol, Port, Name, Synopsis, Solution, Plugin Output.
    The CVE column may hold several CVEs separated by commas — one finding
    is created per CVE. Rows with no CVE become one finding with cve == "".
    """
    findings = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if not any(str(v or "").strip() for v in row.values()):
                continue  # skip blank / separator rows
            cves = CVE_RE.findall(row.get("CVE", "") or "")
            try:
                cvss = float(row.get("CVSS", "") or 0.0)
            except ValueError:
                cvss = 0.0
            base = dict(
                title=(row.get("Name", "") or "").strip(),
                host=(row.get("Host", "") or "").strip(),
                port=(row.get("Port", "") or "").strip(),
                service=(row.get("Protocol", "") or "").strip(),
                cvss=cvss,
                source="nessus",
            )
            if not cves:
                findings.append(Finding(cve="", **base))
            else:
                for cve in sorted(set(c.upper() for c in cves)):
                    findings.append(Finding(cve=cve, **base))
    return findings


def parse_openvas_csv(path):
    """OpenVAS / Greenbone CSV export.

    Expected columns: IP Address, Hostname, Port, NVT Name, CVE, CVSS,
    Severity. (Column names vary by OpenVAS version — this parser accepts
    the common variants listed in _col().)
    """
    def _col(row, *names):
        for n in names:
            if n in row and row[n]:
                return row[n]
        return ""

    findings = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if not any(str(v or "").strip() for v in row.values()):
                continue  # skip blank / separator rows
            cves = CVE_RE.findall(_col(row, "CVE", "CVEs"))
            try:
                cvss = float(_col(row, "CVSS", "CVSS Base") or 0.0)
            except ValueError:
                cvss = 0.0
            host = _col(row, "IP Address", "IP", "Host")
            base = dict(
                title=_col(row, "NVT Name", "NVT", "Name").strip(),
                host=host.strip(),
                port=_col(row, "Port").strip(),
                service=_col(row, "Service").strip(),
                cvss=cvss,
                source="openvas",
            )
            if not cves:
                findings.append(Finding(cve="", **base))
            else:
                for cve in sorted(set(c.upper() for c in cves)):
                    findings.append(Finding(cve=cve, **base))
    return findings


def parse_nmap_xml(path):
    """Nmap XML (-oX) with the vulners NSE script output.

    For each open port, the <script id="vulners"> output lists CVEs with
    scores, e.g.:
        CVE-2021-44228  10.0  https://vulners.com/cve/CVE-2021-44228
    One finding is created per CVE. Ports without vulners output are skipped
    (Nmap alone does not prove a vulnerability — that is honest).
    """
    findings = []
    tree = ET.parse(path)
    for host_el in tree.getroot().iter("host"):
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address")
        host = addr_el.get("addr", "") if addr_el is not None else ""
        ports_el = host_el.find("ports")
        if ports_el is None:
            continue
        for port_el in ports_el.findall("port"):
            portid = port_el.get("portid", "")
            service_el = port_el.find("service")
            service = service_el.get("name", "") if service_el is not None else ""
            for script_el in port_el.findall("script"):
                if script_el.get("id") != "vulners":
                    continue
                output = script_el.get("output", "")
                for line in output.splitlines():
                    m = CVE_RE.search(line)
                    if not m:
                        continue
                    cve = m.group(0).upper()
                    score = 0.0
                    sm = re.search(r"(\d+(?:\.\d+)?)\s+https?://", line)
                    if sm:
                        try:
                            score = float(sm.group(1))
                        except ValueError:
                            score = 0.0
                    findings.append(Finding(
                        cve=cve,
                        title=f"vulners NSE: {service or 'service'} on port {portid}",
                        host=host, port=portid, service=service,
                        cvss=score, source="nmap",
                    ))
    return findings


PARSERS = {"nessus": parse_nessus_csv, "openvas": parse_openvas_csv, "nmap": parse_nmap_xml}


# ---------------------------------------------------------------------------
# Enrichment: KEV + EPSS (free, no keys)
# ---------------------------------------------------------------------------

def load_kev(path):
    """Load the KEV catalog JSON. Returns {CVE: kev-entry-dict}."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    kev = {}
    for v in data.get("vulnerabilities", []):
        # Skip malformed entries instead of crashing on a missing cveID.
        cve = v.get("cveID") if isinstance(v, dict) else None
        if cve:
            kev[str(cve).upper()] = v
    return kev, data.get("catalogVersion", "?"), data.get("dateReleased", "?")


def load_epss_cache(path):
    """Load the local EPSS cache. Returns {CVE: {"epss": float, "date": str}}."""
    p = Path(path)
    if not p.exists():
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def save_epss_cache(path, cache):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2, sort_keys=True)


def refresh_kev(url, path):
    """Download the latest KEV catalog (free, no key). Returns (count, version)."""
    req = urllib.request.Request(url, headers={"User-Agent": "apo/0.5.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.load(r)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return len(data.get("vulnerabilities", [])), data.get("catalogVersion", "?")


def fetch_epss(cves, cache, cache_path):
    """Fetch EPSS for CVEs missing from the cache (batch, max 100 per call).
    Updates the cache in memory AND on disk. Returns number fetched."""
    missing = sorted({c for c in cves if c and c not in cache})
    fetched = 0
    for i in range(0, len(missing), 100):
        batch = missing[i:i + 100]
        url = EPSS_URL + "?cve=" + ",".join(batch)
        req = urllib.request.Request(url, headers={"User-Agent": "apo/0.5.0"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                payload = json.load(r)
        except urllib.error.URLError as e:
            print(f"[!] EPSS fetch failed ({e}). Keeping cached values only.", file=sys.stderr)
            break
        for row in payload.get("data", []):
            if not isinstance(row, dict) or not row.get("cve"):
                continue
            try:
                epss_val = float(row["epss"])
            except (KeyError, TypeError, ValueError):
                continue
            cache[row["cve"].upper()] = {
                "epss": epss_val,
                "percentile": float(row.get("percentile", 0)),
                "date": row.get("date", ""),
            }
            fetched += 1
    if fetched:
        save_epss_cache(cache_path, cache)
    return fetched


# ---------------------------------------------------------------------------
# Ranking
# ---------------------------------------------------------------------------

def rank(findings):
    """Assign tier + score, then sort. Returns the findings in ranked order."""
    for f in findings:
        if f.in_kev:
            f.tier = "P1"
        elif f.epss >= EPSS_P2_THRESHOLD:
            f.tier = "P2"
        elif f.epss >= EPSS_P3_THRESHOLD:
            f.tier = "P3"
        else:
            f.tier = "P4"
        f.score = (100.0 if f.in_kev else 0.0) + f.epss * 10.0

    def due_key(f):
        # Earliest KEV due date first; "9999" (no due date) sorts last.
        return f.kev_due or "9999-99-99"

    def sort_key(f):
        tier_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
        if f.tier == "P1":
            return (tier_order[f.tier], due_key(f), -f.epss, f.cve)
        return (tier_order[f.tier], -f.epss, f.cve)

    return sorted(findings, key=sort_key)


def tier_label(tier):
    return {
        "P1": "P1 FIX NOW",
        "P2": "P2 FIX SOON",
        "P3": "P3 FIX NEXT",
        "P4": "P4 TRACK",
    }[tier]


# ---------------------------------------------------------------------------
# Shared engine (v0.3): every subcommand uses the same KEV / EPSS / MSF
# data layer and the same enrichment rules, so the modes can never drift
# apart. The legacy prioritize path and all new modes call these helpers.
# ---------------------------------------------------------------------------

def load_engine(base, kev_path, epss_path, msf_path, refresh=False, offline=False):
    """Load KEV + EPSS cache + Metasploit map.

    Returns (kev, kev_version, kev_date, epss_cache, msf_map, msf_fallback).
    Raises SystemExit-style ValueError with a human message when the KEV
    catalog cannot be loaded at all.
    """
    if refresh and not offline:
        try:
            count, version = refresh_kev(KEV_URL, kev_path)
            print(f"[+] KEV catalog refreshed: {count} entries (version {version}).")
        except Exception as e:
            print(f"[!] KEV refresh failed ({e}). Using local snapshot.", file=sys.stderr)
    try:
        kev, kev_version, kev_date = load_kev(kev_path)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        raise ValueError(f"Cannot load KEV catalog at {kev_path}: {e}")
    epss_cache = load_epss_cache(epss_path)
    msf_map = load_msf_modules(msf_path)
    msf_fallback = False
    if not msf_map:
        print("[!] Metasploit data file not found or unreadable "
              f"({msf_path}); using the small built-in fallback map "
              f"({len(MSF_FALLBACK)} CVEs).", file=sys.stderr)
        msf_map = dict(MSF_FALLBACK)
        msf_fallback = True
    return kev, kev_version, kev_date, epss_cache, msf_map, msf_fallback


def enrich_findings(findings, kev, epss_cache, msf_map):
    """Fill kev / epss / epss_known / epss_date / msf_module on every finding.

    This is the single enrichment implementation used by every mode.
    A missing or invalid EPSS value is recorded as unknown (epss_known
    False, epss 0.0) — never as a silent 0.000.
    """
    for f in findings:
        if not f.cve:
            continue
        f.kev = kev.get(f.cve, {})
        entry = epss_cache.get(f.cve, {})
        epss_val = entry.get("epss") if isinstance(entry, dict) else None
        try:
            f.epss = float(epss_val)
            f.epss_known = True
        except (TypeError, ValueError):
            f.epss = 0.0
            f.epss_known = False
        f.epss_date = str(entry.get("date", "")) if isinstance(entry, dict) else ""
        f.msf_module = msf_map.get(f.cve, "")
    return findings


def resolve_data_paths(base, kev=None, epss_cache=None, msf=None):
    """Resolve --kev/--epss-cache/--msf arguments against the repo root."""
    def _res(arg, default):
        p = Path(arg) if arg else Path(default)
        return p if p.is_absolute() else base / p
    return (_res(kev, "data/kev.json"), _res(epss_cache, "data/epss-cache.json"),
            _res(msf, "data/msf-modules.json"))


def fetch_epss_for(findings, epss_cache, cache_path, refresh, offline):
    """Fetch EPSS for CVEs missing from the cache when asked (online)."""
    if not (refresh and not offline):
        return 0
    cves = sorted({f.cve for f in findings if f.cve})
    n = fetch_epss(cves, epss_cache, cache_path)
    print(f"[+] EPSS fetched for {n} CVE(s); cache now holds {len(epss_cache)} CVE(s).")
    return n




def _with_glossary(doc: str) -> str:
    """Append the plain-English glossary to an HTML report (v0.5).

    The glossary lives in apo/glossary.py; when this module is used
    standalone (without the apo package) the import fails and the
    report is written unchanged.
    """
    try:
        from .glossary import glossary_html
    except Exception:
        try:
            from glossary import glossary_html
        except Exception:
            return doc
    return doc.replace("</body></html>", glossary_html() + "</body></html>", 1)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def print_table(findings, kev_version, kev_date):
    total = len(findings)
    counts = {t: sum(1 for f in findings if f.tier == t) for t in ("P1", "P2", "P3", "P4")}
    # The fixed columns take 91 characters; the title column takes the
    # rest of the terminal width so rows never wrap. (v0.5 removed the
    # CVSS column: CVSS is never shown and never decides a priority.)
    term_w = shutil.get_terminal_size(fallback=(120, 24)).columns
    title_w = max(20, term_w - 91)
    sep = "-" * (91 + title_w)
    print()
    print(f"KEV-first vulnerability prioritizer v{VERSION}")
    print(f"KEV catalog: version {kev_version} (released {kev_date})")
    print(f"Findings: {total}  |  P1 {counts['P1']}  P2 {counts['P2']}  "
          f"P3 {counts['P3']}  P4 {counts['P4']}")
    print(sep)
    print(f"{'#':>3}  {'Priority':<11} {'CVE':<18} {'Host':<15} {'Port':<6} "
          f"{'EPSS':>6}  {'KEV due':<10}  {'Exploit?':<9}  Title")
    print(sep)
    for i, f in enumerate(findings, 1):
        cve = f.cve or "(no CVE)"
        exploit = "MSF module" if f.msf_module else ("KEV known" if f.in_kev else "-")
        epss_txt = f"{f.epss:>6.3f}" if f.epss_known else "   n/a"
        print(f"{i:>3}  {tier_label(f.tier):<11} {cve:<18} {f.host:<15} "
              f"{f.port:<6} {epss_txt}  "
              f"{(f.kev_due or '-'): <10}  {exploit:<9}  {f.title[:title_w]}")
    print(sep)
    unknown = sum(1 for f in findings if f.cve and not f.epss_known)
    if unknown:
        print(f"[!] EPSS unknown for {unknown} CVE(s) (not in the local cache). "
              "Run with --refresh to fetch real values — do not trust a 0.000 here.")
    if findings:
        top = findings[0]
        top_name = top.cve or top.title
        due = f" (KEV due {top.kev_due})" if top.kev_due else ""
        print(f"Next action: fix {top_name} first{due}.")
    print("P1 = in CISA KEV (exploited in the wild). P2 = EPSS >= 0.50. "
          "P3 = EPSS >= 0.10. P4 = the rest.")
    print("Score = 100 if KEV + EPSS*10. Fix in rank order.")
    print()


def write_html(findings, out_path, kev_version, kev_date, input_name):
    counts = {t: sum(1 for f in findings if f.tier == t) for t in ("P1", "P2", "P3", "P4")}
    rows = []
    for i, f in enumerate(findings, 1):
        cve = f.cve or "(no CVE)"
        kev_cell = f.kev_due or ("yes" if f.in_kev else "-")
        if f.kev.get("knownRansomwareCampaignUse") == "Known":
            kev_cell += " (ransomware)"
        exploit = f.msf_module or ("known exploited" if f.in_kev else "-")
        epss_cell = f"{f.epss:.3f}" if f.epss_known else "n/a"
        rows.append(
            f"<tr class='{f.tier.lower()}'><td>{i}</td>"
            f"<td><span class='badge {f.tier.lower()}'>{tier_label(f.tier)}</span></td>"
            f"<td class='mono'>{html.escape(cve)}</td><td>{html.escape(f.host)}</td>"
            f"<td>{html.escape(f.port)}</td>"
            f"<td>{epss_cell}</td><td>{kev_cell}</td>"
            f"<td class='mono small' title='{html.escape(exploit)}'>"
            f"{html.escape(exploit)}</td>"
            f"<td>{html.escape(f.title)}</td></tr>"
        )
    today = date.today().isoformat()
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KEV-first prioritized fix list — {html.escape(input_name)}</title>
<style>
:root {{ --p1: #b91c1c; --p2: #b45309; --p3: #1d4ed8; --p4: #475569;
        --bg: #f8fafc; --card: #ffffff; --line: #e2e8f0; --text: #0f172a;
        --muted: #64748b; }}
* {{ box-sizing: border-box; }}
body {{ font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
       background: var(--bg); color: var(--text); margin: 0; padding: 0; }}
.wrap {{ max-width: 1180px; margin: 0 auto; padding: 28px 20px 40px; }}
h1 {{ font-size: 1.55em; margin: 0 0 4px; letter-spacing: -0.01em; }}
.sub {{ color: var(--muted); font-size: 0.92em; margin: 0 0 20px; }}
.cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px;
         margin: 0 0 20px; }}
.card {{ background: var(--card); border: 1px solid var(--line);
        border-left: 5px solid var(--p4); border-radius: 8px; padding: 12px 14px; }}
.card.p1 {{ border-left-color: var(--p1); }} .card.p2 {{ border-left-color: var(--p2); }}
.card.p3 {{ border-left-color: var(--p3); }} .card.p4 {{ border-left-color: var(--p4); }}
.card .n {{ font-size: 1.7em; font-weight: 700; line-height: 1.1; }}
.card .l {{ font-size: 0.82em; color: var(--muted); text-transform: uppercase;
           letter-spacing: 0.05em; }}
.tablewrap {{ background: var(--card); border: 1px solid var(--line);
              border-radius: 8px; overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; font-size: 0.88em; min-width: 880px; }}
th, td {{ padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--line);
         vertical-align: top; }}
thead th {{ background: #0f172a; color: #fff; position: sticky; top: 0;
           font-size: 0.82em; text-transform: uppercase; letter-spacing: 0.04em; }}
tbody tr:last-child td {{ border-bottom: none; }}
tr.p1 td {{ background: #fef2f2; }} tr.p2 td {{ background: #fffbeb; }}
tr.p3 td {{ background: #eff6ff; }} tr.p4 td {{ background: #f8fafc; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px;
         font-size: 0.82em; font-weight: 600; color: #fff; white-space: nowrap; }}
.badge.p1 {{ background: var(--p1); }} .badge.p2 {{ background: var(--p2); }}
.badge.p3 {{ background: var(--p3); }} .badge.p4 {{ background: var(--p4); }}
.mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.92em; }}
.small {{ font-size: 0.85em; word-break: break-all; }}
.guide {{ background: var(--card); border: 1px solid var(--line); border-radius: 8px;
         padding: 14px 16px; margin-top: 20px; font-size: 0.92em; line-height: 1.55; }}
.guide b {{ white-space: nowrap; }}
footer {{ color: var(--muted); font-size: 0.83em; margin-top: 22px; line-height: 1.5; }}
@media (max-width: 720px) {{ .cards {{ grid-template-columns: repeat(2, 1fr); }} }}
</style></head><body><div class="wrap">
<h1>KEV-first prioritized fix list</h1>
<p class="sub">Input: {html.escape(input_name)} &nbsp;|&nbsp; Generated: {today} &nbsp;|&nbsp;
KEV catalog version {html.escape(str(kev_version))} (released {html.escape(str(kev_date))})</p>
<div class="cards">
<div class="card p1"><div class="n">{counts['P1']}</div><div class="l">P1 &middot; Fix now</div></div>
<div class="card p2"><div class="n">{counts['P2']}</div><div class="l">P2 &middot; Fix soon</div></div>
<div class="card p3"><div class="n">{counts['P3']}</div><div class="l">P3 &middot; Fix next</div></div>
<div class="card p4"><div class="n">{counts['P4']}</div><div class="l">P4 &middot; Track</div></div>
</div>
<div class="tablewrap"><table>
<thead><tr><th>#</th><th>Priority</th><th>CVE</th><th>Host</th><th>Port</th>
<th>EPSS</th><th>KEV due</th><th>Metasploit module</th><th>Title</th></tr></thead>
<tbody>
{''.join(rows)}
</tbody></table></div>
<div class="guide"><b>How to read this:</b> <b>P1</b> = in the CISA KEV catalog
(attackers already exploit it &mdash; fix first, in due-date order).
<b>P2</b> = not in KEV but EPSS &ge; 0.50 (high chance of exploitation in the
next 30 days). <b>P3</b> = EPSS &ge; 0.10.
<b>P4</b> = everything else &mdash; track it, do not rush it. EPSS
&ldquo;n/a&rdquo; means the value was not in the local cache &mdash; run the tool
with <code>--refresh</code> to fetch it. A missing EPSS is never shown as 0.
The Metasploit column names the highest-ranked framework module that
references the CVE (or &ldquo;-&rdquo; when the framework has none).</div>
<footer>Generated by apo v{VERSION}. KEV data: CISA. EPSS data:
FIRST.org. Metasploit module data: derived from the public Metasploit
framework module metadata (Rapid7). This report ranks scanner findings &mdash;
it does not scan anything. Only test systems you own or have written
permission to test.</footer>
</div></body></html>
"""
    Path(out_path).write_text(_with_glossary(doc), encoding="utf-8")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def cmd_prioritize(argv=None):
    ap = argparse.ArgumentParser(
        prog="apo prioritize",
        description="KEV-first vulnerability prioritizer v" + VERSION,
        epilog="Example: python3 -m apo.kev prioritize --input samples/nessus-sample.csv "
               "--format nessus --html output/report.html")
    ap.add_argument("--input", required=True, help="Scanner output file")
    ap.add_argument("--format", required=True, choices=sorted(PARSERS),
                    help="Input format: nessus (CSV), openvas (CSV), nmap (XML)")
    ap.add_argument("--kev", default="data/kev.json",
                    help="Local KEV catalog JSON (default: data/kev.json)")
    ap.add_argument("--epss-cache", default="data/epss-cache.json",
                    help="Local EPSS cache JSON (default: data/epss-cache.json)")
    ap.add_argument("--msf", default="data/msf-modules.json",
                    help="Metasploit module map JSON (default: data/msf-modules.json)")
    ap.add_argument("--html", default=None, help="Write an HTML report to this path")
    ap.add_argument("--json", default=None, help="Write ranked findings as JSON to this path")
    ap.add_argument("--refresh", action="store_true",
                    help="Download the latest KEV catalog and fetch EPSS for all CVEs "
                         "(needs internet; free, no keys). Updates the local caches.")
    ap.add_argument("--offline", action="store_true",
                    help="Never touch the network; use local caches only.")
    args = ap.parse_args(argv)

    base = BASE_DIR if BASE_DIR is not None else Path(__file__).resolve().parent
    kev_path = Path(args.kev) if Path(args.kev).is_absolute() else base / args.kev
    cache_path = (Path(args.epss_cache) if Path(args.epss_cache).is_absolute()
                  else base / args.epss_cache)
    msf_path = Path(args.msf) if Path(args.msf).is_absolute() else base / args.msf

    if args.refresh and args.offline:
        print("[!] --refresh and --offline contradict each other.", file=sys.stderr)
        return 2

    # 1. Parse the scanner output.
    try:
        findings = PARSERS[args.format](args.input)
    except FileNotFoundError:
        print(f"[!] Input file not found: {args.input}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"[!] Could not parse {args.input} as {args.format}: {e}", file=sys.stderr)
        return 2
    if not findings:
        print(f"[!] No findings parsed from {args.input}. "
              "Check the format and the expected columns (see README.md).", file=sys.stderr)
        return 2

    # 2-4. Load the shared engine (KEV + EPSS + Metasploit), fetch EPSS
    # when asked, enrich every finding, then rank. Same code path as the
    # ssvc / enrich / audit modes — see load_engine / enrich_findings.
    try:
        kev, kev_version, kev_date, epss_cache, msf_map, _fb = load_engine(
            base, kev_path, cache_path, msf_path,
            refresh=args.refresh, offline=args.offline)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    fetch_epss_for(findings, epss_cache, cache_path, args.refresh, args.offline)
    enrich_findings(findings, kev, epss_cache, msf_map)
    ranked = rank(findings)

    # 5. Output.
    print_table(ranked, kev_version, kev_date)
    if args.html:
        try:
            html_path = Path(args.html)
            html_path.parent.mkdir(parents=True, exist_ok=True)
            write_html(ranked, html_path, kev_version, kev_date, Path(args.input).name)
        except OSError as e:
            print(f"[!] Cannot write HTML report to {args.html}: {e}", file=sys.stderr)
            return 2
        print(f"[+] HTML report written: {args.html}")
    if args.json:
        try:
            json_path = Path(args.json)
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(json.dumps([{
                "rank": i, "priority": tier_label(f.tier), "cve": f.cve or None,
                "title": f.title, "host": f.host, "port": f.port,
                "epss": f.epss if f.epss_known else None,
                "epss_known": f.epss_known, "epss_date": f.epss_date,
                "in_kev": f.in_kev, "kev_due_date": f.kev_due or None,
                "kev_name": f.kev.get("vulnerabilityName", "") if f.kev else "",
                "ransomware_campaign": f.kev.get("knownRansomwareCampaignUse", "") if f.kev else "",
                "metasploit_module": f.msf_module or None,
                "score": round(f.score, 2),
            } for i, f in enumerate(ranked, 1)], indent=2), encoding="utf-8")
        except OSError as e:
            print(f"[!] Cannot write JSON to {args.json}: {e}", file=sys.stderr)
            return 2
        print(f"[+] JSON written: {args.json}")
    return 0


# ---------------------------------------------------------------------------
# SSVC (v0.3): CISA Stakeholder-Specific Vulnerability Categorization,
# decision-tree version 2.0.
#
# Decision points and values (CISA SSVC v2.0):
#   Exploitation:       None / PoC / Active
#   Automatable:        No / Yes
#   Technical Impact:   Partial / Total
#   Mission Prevalence: Minimal / Support / Essential
#
# Decision tree (CISA SSVC v2.0) — outcomes: Track, Track*, Attend, Act:
#   Exploitation = Active                                  -> Act
#   Exploitation = PoC, Automatable = Yes, Impact = Total  -> Act
#   Exploitation = PoC, Automatable = Yes, Impact = Partial-> Attend
#   Exploitation = PoC, Automatable = No,  Impact = Total  -> Attend
#   Exploitation = PoC, Automatable = No,  Impact = Partial-> Track*
#   Exploitation = None, Automatable = Yes, Impact = Total -> Attend
#   Exploitation = None, Automatable = Yes, Impact = Partial-> Track*
#   Exploitation = None, Automatable = No                   -> Mission:
#        Essential -> Attend, Support -> Track*, Minimal -> Track
#
# How a scanner finding maps to decision points (HEURISTIC — the analyst
# can override any value with --decisions, and the override is recorded
# in the audit trail):
#   Exploitation: Active = in CISA KEV (attackers already exploit it);
#                 PoC    = a Metasploit module references the CVE;
#                 None   = neither.
#   Automatable:  Yes = a Metasploit module exists, or EPSS >= 0.50
#                 (exploitation is plausibly automatable); else No.
#   Technical Impact (v0.5): Total = in KEV or EPSS >= 0.50; otherwise
#   Partial. CVSS is never used: it is parsed from raw input only.
#   Mission Prevalence: the analyst's call per asset (default Support),
#                 via --mission or a --mission-file {host: level} map.
# ---------------------------------------------------------------------------

SSVC_OUTCOMES = ("Track", "Track*", "Attend", "Act")
SSVC_MISSION_LEVELS = ("Minimal", "Support", "Essential")


def ssvc_outcome(exploitation, automatable, tech_impact, mission):
    """CISA SSVC v2.0 decision tree. Returns Track / Track* / Attend / Act."""
    if exploitation == "Active":
        return "Act"
    if exploitation == "PoC":
        if automatable == "Yes":
            return "Act" if tech_impact == "Total" else "Attend"
        return "Attend" if tech_impact == "Total" else "Track*"
    # Exploitation == "None"
    if automatable == "Yes":
        return "Attend" if tech_impact == "Total" else "Track*"
    return {"Essential": "Attend", "Support": "Track*", "Minimal": "Track"}[mission]


def ssvc_decision_points(f, mission="Support"):
    """Map an enriched Finding to SSVC decision points (heuristic)."""
    if f.in_kev:
        exploitation = "Active"
    elif f.msf_module:
        exploitation = "PoC"
    else:
        exploitation = "None"
    if f.msf_module or (f.epss_known and f.epss >= EPSS_P2_THRESHOLD):
        automatable = "Yes"
    else:
        automatable = "No"
    # v0.5: no CVSS anywhere in the decision. Total impact when the
    # vulnerability is already exploited in the wild (KEV) or highly
    # likely to be exploited soon (EPSS >= 0.50); otherwise Partial.
    # This is a heuristic — the analyst can override it per CVE with
    # --decisions, and the override is recorded in the audit trail.
    tech_impact = ("Total" if (f.in_kev or (f.epss_known and f.epss >= EPSS_P2_THRESHOLD))
                   else "Partial")
    return {"exploitation": exploitation, "automatable": automatable,
            "tech_impact": tech_impact, "mission": mission}


def ssvc_rationale(points):
    """One plain-English sentence explaining why the tree gave this outcome."""
    bits = []
    if points["exploitation"] == "Active":
        bits.append("actively exploited in the wild (CISA KEV)")
    elif points["exploitation"] == "PoC":
        bits.append("a public exploit module exists (Metasploit)")
    else:
        bits.append("no known exploitation")
    bits.append("automation is plausible" if points["automatable"] == "Yes"
                else "automation is not evident")
    bits.append("total technical impact" if points["tech_impact"] == "Total"
                else "partial technical impact")
    bits.append(f"mission prevalence {points['mission'].lower()}")
    return "; ".join(bits) + "."


def ssvc_assess(findings, mission="Support", mission_map=None, overrides=None):
    """Assess every finding through the SSVC tree.

    mission_map: optional {host: mission-level} (per-asset prevalence).
    overrides:   optional {CVE: {exploitation/automatable/tech_impact/mission}}
                 analyst overrides — recorded as overridden in the result.
    Returns a list of dicts (one per finding) in ranked order
    (Act first, then Attend, Track*, Track; ties keep P-tier order).
    """
    mission_map = mission_map or {}
    overrides = overrides or {}
    results = []
    for f in findings:
        level = mission_map.get(f.host, mission)
        points = ssvc_decision_points(f, level)
        overridden = False
        if f.cve and f.cve in overrides:
            allowed = {"exploitation": ("None", "PoC", "Active"),
                       "automatable": ("No", "Yes"),
                       "tech_impact": ("Partial", "Total"),
                       "mission": SSVC_MISSION_LEVELS}
            for k in ("exploitation", "automatable", "tech_impact", "mission"):
                if k in overrides[f.cve] and overrides[f.cve][k] in allowed[k]:
                    points[k] = overrides[f.cve][k]
                    overridden = True
        outcome = ssvc_outcome(points["exploitation"], points["automatable"],
                               points["tech_impact"], points["mission"])
        results.append({
            "cve": f.cve or None, "title": f.title, "host": f.host,
            "port": f.port,
            "epss": f.epss if f.epss_known else None,
            "epss_known": f.epss_known, "in_kev": f.in_kev,
            "kev_due_date": f.kev_due or None,
            "metasploit_module": f.msf_module or None,
            "priority": tier_label(f.tier),
            "exploitation": points["exploitation"],
            "automatable": points["automatable"],
            "tech_impact": points["tech_impact"],
            "mission": points["mission"],
            "ssvc": outcome, "overridden": overridden,
            "rationale": ssvc_rationale(points),
        })
    order = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}
    tier_order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    return sorted(results, key=lambda r: (
        order[r["ssvc"]], tier_order.get(r["priority"][:2], 3),
        -(r["epss"] or 0.0), r["cve"] or ""))


def canonical_json(payload):
    """Deterministic JSON (sorted keys, tight separators) for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def snapshot_hash(payload):
    """SHA-256 of the canonical JSON — the reproducibility fingerprint."""
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def build_audit_trail(results, input_name, input_sha256, kev_version, kev_date,
                      epss_cache, msf_fallback, extra=None):
    """Build the audit-trail payload: data provenance + decisions + hash.

    The trail is self-verifying: it stores the canonical payload, and
    snapshot_hash(payload) is recorded alongside it, so anyone can
    recompute the hash and prove the decisions were not edited afterwards.
    Suitable as evidence for DORA / PCI DSS / BOD 19-02 reviews.
    """
    epss_dates = [e.get("date", "") for e in epss_cache.values()
                  if isinstance(e, dict) and e.get("date")]
    payload = {
        "tool": "apo",
        "version": VERSION,
        "mode": "ssvc",
        "method": "CISA SSVC decision tree v2.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input": {"name": input_name, "sha256": input_sha256},
        "data_provenance": {
            "kev_catalog_version": str(kev_version),
            "kev_catalog_date": str(kev_date),
            "epss_cache_entries": len(epss_cache),
            "epss_cache_latest_date": max(epss_dates) if epss_dates else "",
            "msf_fallback_map_used": bool(msf_fallback),
        },
        "decisions": results,
    }
    if extra:
        payload.update(extra)
    payload["snapshot_hash"] = snapshot_hash(payload)
    return payload


def verify_audit_trail(trail):
    """Recompute the snapshot hash from the stored payload.

    Returns (ok, message). The stored hash covers every field except
    itself, so any edit to a decision, a date or the input hash breaks it.
    """
    stored = trail.get("snapshot_hash", "")
    payload = {k: v for k, v in trail.items() if k != "snapshot_hash"}
    recomputed = snapshot_hash(payload)
    if recomputed == stored:
        return True, "snapshot hash matches — audit trail is intact."
    return False, ("snapshot hash MISMATCH — the trail was edited after "
                   f"generation (stored {stored[:12]}..., recomputed "
                   f"{recomputed[:12]}...).")


def print_ssvc_table(results, kev_version, kev_date):
    counts = {o: sum(1 for r in results if r["ssvc"] == o) for o in SSVC_OUTCOMES}
    # The fixed columns take 79 characters; the title column takes the
    # rest of the terminal width so rows never wrap. (v0.3 first used 76
    # and produced 123-char rows that wrapped on a 120-column screen.)
    term_w = shutil.get_terminal_size(fallback=(120, 24)).columns
    title_w = max(20, term_w - 79)
    sep = "-" * (79 + title_w)
    print()
    print(f"SSVC prioritisation (CISA SSVC v2.0) — apo v{VERSION}")
    print(f"KEV catalog: version {kev_version} (released {kev_date})")
    print(f"Decisions: {len(results)}  |  Act {counts['Act']}  "
          f"Attend {counts['Attend']}  Track* {counts['Track*']}  "
          f"Track {counts['Track']}")
    print(sep)
    print(f"{'#':>3}  {'SSVC':<7} {'CVE':<18} {'Host':<15} {'Exploit':<6} "
          f"{'Auto':<4} {'Impact':<7} {'Mission':<9}  Title")
    print(sep)
    for i, r in enumerate(results, 1):
        print(f"{i:>3}  {r['ssvc']:<7} {(r['cve'] or '(no CVE)'): <18} "
              f"{r['host']:<15} {r['exploitation']:<6} {r['automatable']:<4} "
              f"{r['tech_impact']:<7} {r['mission']:<9}  "
              f"{r['title'][:title_w]}")
    print(sep)
    act = [r for r in results if r["ssvc"] == "Act"]
    if act:
        top = act[0]
        for line in textwrap.wrap(
                f"Next action: act on {top['cve'] or top['title']} first — "
                f"{top['rationale']}", width=term_w):
            print(line)
    for line in textwrap.wrap(
            "Act = fix now. Attend = schedule soon. Track* = watch closely. "
            "Track = monitor. Decision points are heuristics unless "
            "overridden; see the audit trail for the full reasoning.",
            width=term_w):
        print(line)
    print()


def write_ssvc_html(results, out_path, kev_version, kev_date, input_name):
    counts = {o: sum(1 for r in results if r["ssvc"] == o) for o in SSVC_OUTCOMES}
    rows = []
    for i, r in enumerate(results, 1):
        cls = {"Act": "act", "Attend": "attend",
               "Track*": "trackstar", "Track": "track"}[r["ssvc"]]
        epss_cell = f"{r['epss']:.3f}" if r['epss'] is not None else "n/a"
        rows.append(
            f"<tr class='{cls}'><td>{i}</td>"
            f"<td><span class='badge {cls}'>{r['ssvc']}</span></td>"
            f"<td class='mono'>{(html.escape(r['cve'] or '(no CVE)'))}</td>"
            f"<td>{html.escape(r['host'])}</td><td>{html.escape(r['port'])}</td>"
            f"<td>{epss_cell}</td>"
            f"<td>{r['exploitation']}</td><td>{r['automatable']}</td>"
            f"<td>{r['tech_impact']}</td><td>{r['mission']}</td>"
            f"<td>{html.escape(r['rationale'])}</td>"
            f"<td>{html.escape(r['title'])}</td></tr>"
        )
    today = date.today().isoformat()
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SSVC prioritisation — {html.escape(input_name)}</title>
<style>
:root {{ --act: #b91c1c; --attend: #b45309; --trackstar: #1d4ed8; --track: #475569;
        --bg: #f8fafc; --card: #ffffff; --line: #e2e8f0; --text: #0f172a; --muted: #64748b; }}
* {{ box-sizing: border-box; }}
body {{ font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
       background: var(--bg); color: var(--text); margin: 0; padding: 0; }}
.wrap {{ max-width: 1180px; margin: 0 auto; padding: 28px 20px 40px; }}
h1 {{ font-size: 1.55em; margin: 0 0 4px; }}
.sub {{ color: var(--muted); font-size: 0.92em; margin: 0 0 20px; }}
.cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 0 0 20px; }}
.card {{ background: var(--card); border: 1px solid var(--line); border-left: 5px solid var(--track);
        border-radius: 8px; padding: 12px 14px; }}
.card.act {{ border-left-color: var(--act); }} .card.attend {{ border-left-color: var(--attend); }}
.card.trackstar {{ border-left-color: var(--trackstar); }}
.card .n {{ font-size: 1.7em; font-weight: 700; }}
.card .l {{ font-size: 0.82em; color: var(--muted); text-transform: uppercase; }}
.tablewrap {{ background: var(--card); border: 1px solid var(--line); border-radius: 8px; overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; font-size: 0.88em; min-width: 980px; }}
th, td {{ padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--line); vertical-align: top; }}
thead th {{ background: #0f172a; color: #fff; position: sticky; top: 0; font-size: 0.82em;
           text-transform: uppercase; letter-spacing: 0.04em; }}
tr.act td {{ background: #fef2f2; }} tr.attend td {{ background: #fffbeb; }}
tr.trackstar td {{ background: #eff6ff; }} tr.track td {{ background: #f8fafc; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.82em;
         font-weight: 600; color: #fff; white-space: nowrap; }}
.badge.act {{ background: var(--act); }} .badge.attend {{ background: var(--attend); }}
.badge.trackstar {{ background: var(--trackstar); }} .badge.track {{ background: var(--track); }}
.mono {{ font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 0.92em; }}
.guide {{ background: var(--card); border: 1px solid var(--line); border-radius: 8px;
         padding: 14px 16px; margin-top: 20px; font-size: 0.92em; line-height: 1.55; }}
footer {{ color: var(--muted); font-size: 0.83em; margin-top: 22px; line-height: 1.5; }}
@media (max-width: 720px) {{ .cards {{ grid-template-columns: repeat(2, 1fr); }} }}
</style></head><body><div class="wrap">
<h1>SSVC prioritisation (CISA SSVC v2.0)</h1>
<p class="sub">Input: {html.escape(input_name)} &nbsp;|&nbsp; Generated: {today} &nbsp;|&nbsp;
KEV catalog version {html.escape(str(kev_version))} (released {html.escape(str(kev_date))})</p>
<div class="cards">
<div class="card act"><div class="n">{counts['Act']}</div><div class="l">Act</div></div>
<div class="card attend"><div class="n">{counts['Attend']}</div><div class="l">Attend</div></div>
<div class="card trackstar"><div class="n">{counts['Track*']}</div><div class="l">Track*</div></div>
<div class="card"><div class="n">{counts['Track']}</div><div class="l">Track</div></div>
</div>
<div class="tablewrap"><table>
<thead><tr><th>#</th><th>SSVC</th><th>CVE</th><th>Host</th><th>Port</th>
<th>EPSS</th><th>Exploitation</th><th>Automatable</th><th>Impact</th><th>Mission</th>
<th>Why</th><th>Title</th></tr></thead>
<tbody>
{''.join(rows)}
</tbody></table></div>
<div class="guide"><b>How to read this:</b> each finding is run through the CISA
SSVC v2.0 decision tree. <b>Act</b> = fix now (actively exploited, or a
proof-of-concept exists and the impact is total). <b>Attend</b> = schedule
soon. <b>Track*</b> = watch closely. <b>Track</b> = monitor. Exploitation is
Active when the CVE is in the CISA KEV catalog, PoC when a Metasploit module
references it, otherwise None. Automatable is Yes when a module exists or
EPSS &ge; 0.50. Technical impact is Total when the CVE is in KEV or
EPSS &ge; 0.50. Mission
prevalence is the analyst's call (default Support) and can be overridden per
host or per CVE — overrides are recorded in the audit trail, which carries a
SHA-256 snapshot hash so the decisions can be proven unedited later.</div>
<footer>Generated by apo v{VERSION} (SSVC mode). KEV data: CISA.
EPSS data: FIRST.org. Metasploit module data: derived from the public
Metasploit framework module metadata (Rapid7). This report ranks scanner
findings — it does not scan anything. Only test systems you own or have
written permission to test.</footer>
</div></body></html>
"""
    Path(out_path).write_text(_with_glossary(doc), encoding="utf-8")


# ---------------------------------------------------------------------------
# Enrich (v0.3): fill the evidenced gap — DefectDojo Community Edition
# does not look KEV / EPSS up (that is a Pro feature), and Greenbone puts
# EPSS prioritisation in the Enterprise feed only, not the Community feed.
# This mode takes findings those tools already produced and enriches them
# with KEV + EPSS + Metasploit data, then exports them in DefectDojo's own
# import format (generic CSV) or as API-style JSON.
#
# DefectDojo generic findings import CSV columns (per DefectDojo docs):
#   Date, Title, CweId, Url, Severity, Description, Mitigation, Impact,
#   References, Active, Verified, False Positive, Duplicate,
#   Out of Scope, Risk Accepted
# Severity is remapped from the KEV-first tier, because the scanner's
# original severity is usually plain CVSS: P1 -> Critical, P2 -> High,
# P3 -> Medium, P4 -> Low. The original severity is kept in the
# description so nothing is silently lost.
# ---------------------------------------------------------------------------

TIER_TO_SEVERITY = {"P1": "Critical", "P2": "High", "P3": "Medium", "P4": "Low"}
DEFECTDOJO_COLUMNS = ["Date", "Title", "CweId", "Url", "Severity",
                      "Description", "Mitigation", "Impact", "References",
                      "Active", "Verified", "False Positive", "Duplicate",
                      "Out of Scope", "Risk Accepted"]


def parse_defectdojo_csv(path):
    """DefectDojo generic findings import CSV.

    CVEs are pulled from Title, Description and References (whichever
    carries them). Rows with no CVE become one finding with cve == "".
    """
    findings = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if not any(str(v or "").strip() for v in row.values()):
                continue
            text = " ".join(str(row.get(c, "") or "") for c in
                            ("Title", "Description", "References"))
            cves = CVE_RE.findall(text)
            try:
                cvss = float(row.get("CVSS", "") or 0.0)
            except ValueError:
                cvss = 0.0
            base = dict(
                title=(row.get("Title", "") or "").strip(),
                host=(row.get("Url", "") or "").strip(),
                port="",
                service="",
                cvss=cvss,
                source="defectdojo",
            )
            if not cves:
                findings.append(Finding(cve="", **base))
            else:
                for cve in sorted(set(c.upper() for c in cves)):
                    findings.append(Finding(cve=cve, **base))
    return findings


def enrich_description(f, original=""):
    """Build the enriched description for one finding.

    Keeps the original description (when present) and appends the KEV /
    EPSS / Metasploit evidence with its sources, so the enrichment is
    inspectable and never overwrites scanner data.
    """
    lines = []
    if original.strip():
        lines.append(original.strip())
        lines.append("")
    lines.append("[apo enrichment — CISA KEV + FIRST EPSS + Metasploit]")
    if f.in_kev:
        lines.append(f"- CISA KEV: YES — exploited in the wild; fix due "
                     f"{f.kev_due or 'date not listed'}. "
                     f"Vulnerability: {f.kev.get('vulnerabilityName', '')}.")
    else:
        lines.append("- CISA KEV: no — not in the Known Exploited "
                     "Vulnerabilities catalog.")
    if f.epss_known:
        lines.append(f"- EPSS: {f.epss:.3f} (probability of exploitation "
                     f"in the next 30 days, FIRST.org, {f.epss_date}).")
    else:
        lines.append("- EPSS: unknown (not in the local cache).")
    if f.msf_module:
        lines.append(f"- Metasploit module: {f.msf_module}")
    else:
        lines.append("- Metasploit module: none in the framework for this CVE.")
    lines.append(f"- Priority: {tier_label(f.tier)} (score {f.score:.1f}).")
    return "\n".join(lines)


def enrich_references(f, original=""):
    """Original references plus the evidence sources."""
    refs = [r.strip() for r in (original or "").split() if r.strip()]
    if f.cve:
        refs.append(f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
        refs.append(f"https://api.first.org/data/v1/epss?cve={f.cve}")
        refs.append(f"https://nvd.nist.gov/vuln/detail/{f.cve}")
    return " ".join(refs)


def write_defectdojo_csv(ranked, out_path, original_rows=None):
    """Write enriched findings as a DefectDojo generic-import CSV."""
    original_rows = original_rows or {}
    today = date.today().isoformat()
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=DEFECTDOJO_COLUMNS)
        w.writeheader()
        for f in ranked:
            orig = original_rows.get(f.cve or f.title, {})
            w.writerow({
                "Date": orig.get("Date", today),
                "Title": f.title or f.cve,
                "CweId": orig.get("CweId", ""),
                "Url": orig.get("Url", f.host),
                "Severity": TIER_TO_SEVERITY[f.tier],
                "Description": enrich_description(f, orig.get("Description", "")),
                "Mitigation": orig.get("Mitigation", ""),
                "Impact": orig.get("Impact", ""),
                "References": enrich_references(f, orig.get("References", "")),
                "Active": "True",
                "Verified": "True",
                "False Positive": "False",
                "Duplicate": "False",
                "Out of Scope": "False",
                "Risk Accepted": "False",
            })


def write_defectdojo_json(ranked, out_path):
    """Write enriched findings as DefectDojo API-style JSON.

    Fields follow the DefectDojo findings API (POST /api/v2/findings/):
    title, severity, cve, description, references, active, verified,
    numerical_severity. Enrichment fields are extra keys, not replacements.
    """
    data = [{
        "title": f.title or f.cve,
        "severity": TIER_TO_SEVERITY[f.tier],
        "cve": f.cve or None,
        "description": enrich_description(f),
        "references": enrich_references(f),
        "active": True,
        "verified": True,
        "epss": f.epss if f.epss_known else None,
        "epss_known": f.epss_known,
        "in_kev": f.in_kev,
        "kev_due_date": f.kev_due or None,
        "metasploit_module": f.msf_module or None,
        "priority": tier_label(f.tier),
        "score": round(f.score, 2),
    } for f in ranked]
    Path(out_path).write_text(json.dumps(data, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# Audit (v0.3): small-network / MSP audit from an Nmap XML (-oX, -sV).
#
# The tool READS the Nmap XML you give it. It never runs Nmap itself,
# never opens connections to targets and never attempts logins or
# credentials — run Nmap only on systems you own or have written
# permission to test, then hand the XML to this mode.
#
# What it flags, in plain English:
#   exposed-service   — a port that should never face a network unguarded
#                       (Telnet, FTP, RDP, SMB, VNC, databases ...).
#   outdated-service  — a service version older than the minimum in the
#                       bundled knowledge base (data/service-risks.json).
#   default-credential-risk — a service famous for default / weak
#                       credentials is exposed. The tool FLAGS the risk
#                       only; it never tries a password.
# CVE findings from vulners NSE output are ranked with the same engine
# as the prioritize mode, so the audit report has one fix order.
# ---------------------------------------------------------------------------

DEFAULT_RISKS_PATH = "data/service-risks.json"
DEFAULT_CLIENTS_PATH = "data/clients.json"


def parse_version_tuple(text):
    """Turn a version string into a comparable int tuple.

    "8.9p1" -> (8, 9, 1); "2.4.49" -> (2, 4, 49); "7.2" -> (7, 2).
    Non-numeric parts are dropped; an empty result is None.
    """
    if not text:
        return None
    nums = re.findall(r"\d+", str(text))
    if not nums:
        return None
    return tuple(int(n) for n in nums)


def version_is_below(version, minimum):
    """True when version < minimum (both version strings)."""
    v = parse_version_tuple(version)
    m = parse_version_tuple(minimum)
    if v is None or m is None:
        return False
    n = max(len(v), len(m))
    v = v + (0,) * (n - len(v))
    m = m + (0,) * (n - len(m))
    return v < m


def load_service_risks(path):
    """Load the service-risk knowledge base. Returns the parsed dict."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("service-risks file must be a JSON object")
    return data


def parse_nmap_services(path):
    """Parse an Nmap XML (-oX) into per-host open-port records.

    Returns a list of {"host": str, "ports": [ {port, protocol, state,
    service, product, version, extrainfo} ]}. Hosts with no open ports
    are kept (with an empty ports list) so the audit can say so.
    """
    hosts = []
    tree = ET.parse(path)
    for host_el in tree.getroot().iter("host"):
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host_el.find("address")
        host = addr_el.get("addr", "") if addr_el is not None else ""
        ports = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                state = state_el.get("state", "") if state_el is not None else ""
                if state != "open":
                    continue
                service_el = port_el.find("service")
                ports.append({
                    "port": port_el.get("portid", ""),
                    "protocol": port_el.get("protocol", "tcp"),
                    "state": state,
                    "service": service_el.get("name", "") if service_el is not None else "",
                    "product": service_el.get("product", "") if service_el is not None else "",
                    "version": service_el.get("version", "") if service_el is not None else "",
                    "extrainfo": service_el.get("extrainfo", "") if service_el is not None else "",
                })
        hosts.append({"host": host, "ports": ports})
    return hosts


def audit_services(hosts, risks):
    """Analyse parsed Nmap services against the knowledge base.

    Returns a list of audit findings: {severity, category, title, plain,
    action, host, port, service}. Severity: high / medium / low.
    """
    findings = []
    exposed_by_port = {}
    for r in risks.get("exposed_services", []):
        exposed_by_port.setdefault(str(r.get("port")), r)
    outdated_rules = risks.get("outdated", [])
    cred_services = {s.lower() for s in risks.get("default_credential_services", [])}

    for h in hosts:
        for p in h["ports"]:
            port, service = p["port"], (p["service"] or "").lower()
            product = p["product"] or service
            # 1. Exposed dangerous service (match by port, then by name).
            rule = exposed_by_port.get(port)
            if rule is None:
                for r in risks.get("exposed_services", []):
                    if (r.get("service") or "").lower() == service and service:
                        rule = r
                        break
            if rule:
                findings.append({
                    "severity": rule.get("risk", "high"),
                    "category": "exposed-service",
                    "title": rule.get("title", f"{service} exposed on port {port}"),
                    "plain": rule.get("plain", ""),
                    "action": rule.get("action", ""),
                    "host": h["host"], "port": port, "service": service,
                })
            # 2. Outdated service version.
            for rule in outdated_rules:
                prod = (rule.get("product") or "").lower()
                if prod and prod in product.lower():
                    ver = p["version"] or p["extrainfo"]
                    if ver and version_is_below(ver, rule.get("below", "")):
                        findings.append({
                            "severity": rule.get("risk", "medium"),
                            "category": "outdated-service",
                            "title": rule.get("title", f"Outdated {product}"),
                            "plain": (rule.get("plain", "") + " "
                                      f"Detected version: {ver}."),
                            "action": rule.get("action", ""),
                            "host": h["host"], "port": port, "service": service,
                        })
                        break
            # 3. Default-credential exposure flag (never attempts a login).
            if service in cred_services:
                findings.append({
                    "severity": "medium",
                    "category": "default-credential-risk",
                    "title": f"Check default credentials on {service} "
                             f"(port {port})",
                    "plain": (f"{service or 'This service'} on port {port} "
                              "is reachable, and this kind of service is "
                              "famous for shipping with default or weak "
                              "credentials. This tool does NOT try any "
                              "password — check by hand that the default "
                              "accounts are disabled or changed."),
                    "action": ("Verify by hand: disable default accounts, "
                               "change every default password, and restrict "
                               "access to this port."),
                    "host": h["host"], "port": port, "service": service,
                })
    sev_order = {"high": 0, "medium": 1, "low": 2}
    return sorted(findings, key=lambda x: (sev_order.get(x["severity"], 3),
                                           x["category"], x["host"], x["port"]))


# --- Multi-client visit store ---------------------------------------------

def load_clients_store(path):
    """Load the clients JSON store ({clients: {name: {visits: [...]}}})."""
    p = Path(path)
    if not p.exists():
        return {"clients": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"clients": {}}
    if not isinstance(data, dict) or not isinstance(data.get("clients"), dict):
        return {"clients": {}}
    return data


def save_clients_store(path, store):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(store, indent=2, sort_keys=True), encoding="utf-8")


def record_visit(store, client, summary):
    """Append one visit for a client; returns (visit, previous_visit)."""
    entry = store.setdefault("clients", {}).setdefault(client, {"visits": []})
    visits = entry["visits"]
    previous = visits[-1] if visits else None
    visit = dict(summary)
    visit["date"] = date.today().isoformat()
    visits.append(visit)
    return visit, previous


def visit_delta(visit, previous):
    """Change vs the previous visit (None when this is the first visit)."""
    if not previous:
        return None
    out = {}
    for k in ("p1", "p2", "p3", "p4", "exposed", "outdated", "hosts", "open_ports"):
        out[k] = visit.get(k, 0) - previous.get(k, 0)
    return out


def _audit_html_shell(title, company, body, version_note):
    today = date.today().isoformat()
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} — {html.escape(company)}</title>
<style>
:root {{ --high: #b91c1c; --med: #b45309; --low: #1d4ed8;
        --bg: #f8fafc; --card: #ffffff; --line: #e2e8f0; --text: #0f172a; --muted: #64748b; }}
* {{ box-sizing: border-box; }}
body {{ font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
       background: var(--bg); color: var(--text); margin: 0; padding: 0; }}
.wrap {{ max-width: 1100px; margin: 0 auto; padding: 28px 20px 40px; }}
h1 {{ font-size: 1.55em; margin: 0 0 4px; }}
h2 {{ font-size: 1.15em; margin: 28px 0 10px; }}
.sub {{ color: var(--muted); font-size: 0.92em; margin: 0 0 20px; }}
.cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 0 0 20px; }}
.card {{ background: var(--card); border: 1px solid var(--line); border-left: 5px solid var(--low);
        border-radius: 8px; padding: 12px 14px; }}
.card.high {{ border-left-color: var(--high); }} .card.med {{ border-left-color: var(--med); }}
.card .n {{ font-size: 1.7em; font-weight: 700; }}
.card .l {{ font-size: 0.82em; color: var(--muted); text-transform: uppercase; }}
.tablewrap {{ background: var(--card); border: 1px solid var(--line); border-radius: 8px; overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; font-size: 0.88em; min-width: 760px; }}
th, td {{ padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--line); vertical-align: top; }}
thead th {{ background: #0f172a; color: #fff; font-size: 0.82em; text-transform: uppercase; }}
tr.high td {{ background: #fef2f2; }} tr.medium td {{ background: #fffbeb; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.82em;
         font-weight: 600; color: #fff; white-space: nowrap; }}
.badge.high {{ background: var(--high); }} .badge.medium {{ background: var(--med); }}
.badge.low {{ background: var(--low); }}
.badge.p1 {{ background: var(--high); }} .badge.p2 {{ background: var(--med); }}
.badge.p3 {{ background: var(--low); }} .badge.p4 {{ background: var(--muted); }}
.mono {{ font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 0.92em; }}
.note {{ background: var(--card); border: 1px solid var(--line); border-radius: 8px;
        padding: 14px 16px; margin-top: 20px; font-size: 0.92em; line-height: 1.55; }}
footer {{ color: var(--muted); font-size: 0.83em; margin-top: 22px; line-height: 1.5; }}
.up {{ color: var(--high); font-weight: 700; }} .down {{ color: #15803d; font-weight: 700; }}
.same {{ color: var(--muted); }}
@media (max-width: 720px) {{ .cards {{ grid-template-columns: repeat(2, 1fr); }} }}
</style></head><body><div class="wrap">
<h1>{html.escape(title)}</h1>
<p class="sub">{html.escape(company)} &nbsp;|&nbsp; {today}</p>
{body}
<footer>{version_note}</footer>
</div></body></html>
"""


def write_audit_html(audit_findings, ranked, hosts, visit, previous, out_path,
                     company, client, input_name):
    """White-label client audit report: the MSP's company name is the brand.

    The report header shows the client's company name; the only tool credit
    is one small footer line. Findings are plain English, one fix order.
    """
    counts = {t: sum(1 for f in ranked if f.tier == t) for t in ("P1", "P2", "P3", "P4")}
    sev = {"high": sum(1 for a in audit_findings if a["severity"] == "high"),
           "medium": sum(1 for a in audit_findings if a["severity"] == "medium"),
           "low": sum(1 for a in audit_findings if a["severity"] == "low")}
    delta = visit_delta(visit, previous)
    if delta is None:
        trend = "<p class='sub'>First visit recorded for this client — the next visit will show the trend.</p>"
    else:
        def _d(k, label):
            v = delta[k]
            cls = "same" if v == 0 else ("up" if v > 0 else "down")
            sign = "+" if v > 0 else ""
            return f"<span class='{cls}'>{label} {sign}{v}</span>"
        trend = ("<p class='sub'>Since the last visit: "
                 + ", ".join([_d("p1", "P1"), _d("exposed", "exposed services"),
                              _d("outdated", "outdated services")]) + ".</p>")

    rows = []
    for a in audit_findings:
        rows.append(
            f"<tr class='{a['severity']}'><td><span class='badge {a['severity']}'>"
            f"{a['severity'].upper()}</span></td>"
            f"<td>{html.escape(a['title'])}</td>"
            f"<td>{html.escape(a['host'])}</td><td>{html.escape(a['port'])}</td>"
            f"<td>{html.escape(a['plain'])}</td>"
            f"<td>{html.escape(a['action'])}</td></tr>")
    cve_rows = []
    for i, f in enumerate(ranked, 1):
        epss_cell = f"{f.epss:.3f}" if f.epss_known else "n/a"
        cve_rows.append(
            f"<tr><td>{i}</td><td><span class='badge {f.tier.lower()}'>"
            f"{tier_label(f.tier)}</span></td>"
            f"<td class='mono'>{html.escape(f.cve or '(no CVE)')}</td>"
            f"<td>{html.escape(f.host)}</td>"
            f"<td>{epss_cell}</td>"
            f"<td>{f.kev_due or '-'}</td>"
            f"<td>{html.escape(f.msf_module or '-')}</td>"
            f"<td>{html.escape(f.title)}</td></tr>")

    body = f"""
<div class="cards">
<div class="card high"><div class="n">{sev['high']}</div><div class="l">High findings</div></div>
<div class="card med"><div class="n">{sev['medium']}</div><div class="l">Medium findings</div></div>
<div class="card"><div class="n">{counts['P1']}</div><div class="l">P1 vulnerabilities</div></div>
<div class="card"><div class="n">{len(hosts)}</div><div class="l">Hosts checked</div></div>
</div>
{trend}
<h2>Network findings — what we found, in plain English</h2>
<div class="tablewrap"><table>
<thead><tr><th>Severity</th><th>Finding</th><th>Host</th><th>Port</th>
<th>What it means</th><th>What to do</th></tr></thead>
<tbody>{''.join(rows) if rows else "<tr><td colspan='6'>No exposed or outdated services found.</td></tr>"}</tbody>
</table></div>
<h2>Vulnerabilities, ranked by what attackers actually exploit</h2>
<div class="tablewrap"><table>
<thead><tr><th>#</th><th>Priority</th><th>CVE</th><th>Host</th><th>EPSS</th>
<th>KEV due</th><th>Metasploit module</th><th>Title</th></tr></thead>
<tbody>{''.join(cve_rows) if cve_rows else "<tr><td colspan='9'>No CVE findings in the scan.</td></tr>"}</tbody>
</table></div>
<div class="note"><b>About this report.</b> P1 means the vulnerability is in the
CISA KEV catalog — attackers already exploit it. P2 means a high chance of
exploitation in the next 30 days (EPSS &ge; 0.50). P3 and P4 follow after.
"Check default credentials" findings are flags only: no password was tried.
The scan this report is based on ({html.escape(input_name)}) was run by your
IT provider on systems you own — ask them if anything here is unclear.</div>
"""
    doc = _audit_html_shell(f"Network security audit — {client}", company, body,
                            f"Audit prepared by {html.escape(company)}. "
                            f"Generated with apo v{VERSION}.")
    Path(out_path).write_text(_with_glossary(doc), encoding="utf-8")


def write_clients_report_html(store, out_path, company, client=None):
    """Multi-client report: visit history and trends per client."""
    clients = store.get("clients", {})
    names = [client] if client else sorted(clients)
    sections = []
    for name in names:
        entry = clients.get(name, {"visits": []})
        visits = entry["visits"]
        rows = []
        for i, v in enumerate(visits):
            prev = visits[i - 1] if i else None
            d = visit_delta(v, prev) if prev else None
            def _cell(k):
                if d is None:
                    return str(v.get(k, 0))
                val = v.get(k, 0)
                ch = d[k]
                sign = "+" if ch > 0 else ""
                return f"{val} ({sign}{ch})" if ch else str(val)
            rows.append(
                f"<tr><td>{html.escape(v.get('date', ''))}</td>"
                f"<td>{v.get('hosts', 0)}</td><td>{v.get('open_ports', 0)}</td>"
                f"<td>{_cell('p1')}</td><td>{_cell('p2')}</td>"
                f"<td>{_cell('exposed')}</td><td>{_cell('outdated')}</td></tr>")
        sections.append(
            f"<h2>{html.escape(name)}</h2>"
            "<div class='tablewrap'><table>"
            "<thead><tr><th>Visit</th><th>Hosts</th><th>Open ports</th>"
            "<th>P1 (change)</th><th>P2 (change)</th>"
            "<th>Exposed (change)</th><th>Outdated (change)</th></tr></thead>"
            f"<tbody>{''.join(rows) if rows else '<tr><td colspan=7>No visits recorded yet.</td></tr>'}</tbody>"
            "</table></div>")
    body = "\n".join(sections) if sections else "<p>No clients in the store yet.</p>"
    body += ("<div class='note'><b>Reading the trend.</b> Numbers in brackets "
             "show the change since the previous visit — a negative P1 change "
             "means the client fixed vulnerabilities. This report is built from "
             "the audit visit store (data/clients.json by default).</div>")
    doc = _audit_html_shell("Client security overview", company, body,
                            f"Prepared by {html.escape(company)}. "
                            f"Generated with apo v{VERSION}.")
    Path(out_path).write_text(_with_glossary(doc), encoding="utf-8")


# ---------------------------------------------------------------------------
# Subcommands (v0.3)
# ---------------------------------------------------------------------------

def add_engine_args(p):
    """Shared --kev / --epss-cache / --msf / --refresh / --offline flags."""
    p.add_argument("--kev", default="data/kev.json",
                   help="Local KEV catalog JSON (default: data/kev.json)")
    p.add_argument("--epss-cache", default="data/epss-cache.json",
                   help="Local EPSS cache JSON (default: data/epss-cache.json)")
    p.add_argument("--msf", default="data/msf-modules.json",
                   help="Metasploit module map JSON (default: data/msf-modules.json)")
    p.add_argument("--refresh", action="store_true",
                   help="Download the latest KEV catalog and fetch EPSS "
                        "(needs internet; free, no keys).")
    p.add_argument("--offline", action="store_true",
                   help="Never touch the network; use local caches only.")


def _load_json_file(path, what):
    """Load a JSON file or return an error string (None on success)."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data, None
    except FileNotFoundError:
        return None, f"{what} file not found: {path}"
    except json.JSONDecodeError as e:
        return None, f"{what} file is not valid JSON ({path}): {e}"


def cmd_ssvc(argv=None):
    ap = argparse.ArgumentParser(
        prog="apo ssvc",
        description="CISA SSVC v2.0 prioritisation with audit trail (v" + VERSION + ")")
    ap.add_argument("--input", default=None, help="Scanner output file")
    ap.add_argument("--format", default=None, choices=sorted(PARSERS),
                    help="Input format: nessus (CSV), openvas (CSV), nmap (XML)")
    ap.add_argument("--mission", default="Support",
                    choices=list(SSVC_MISSION_LEVELS),
                    help="Mission prevalence for all hosts (default: Support)")
    ap.add_argument("--mission-file", default=None,
                    help="JSON {host: mission-level} for per-asset prevalence")
    ap.add_argument("--decisions", default=None,
                    help="JSON {CVE: {exploitation/automatable/tech_impact/mission}} "
                         "analyst overrides (recorded in the trail)")
    ap.add_argument("--out", default=None,
                    help="Write the audit trail JSON (with snapshot hash) to this path")
    ap.add_argument("--html", default=None, help="Write an SSVC HTML report to this path")
    ap.add_argument("--json", default=None, help="Write SSVC decisions as JSON to this path")
    ap.add_argument("--verify", default=None,
                    help="Verify a previously written audit trail file and exit")
    add_engine_args(ap)
    args = ap.parse_args(argv)

    if args.verify:
        trail, err = _load_json_file(args.verify, "Audit trail")
        if err:
            print(f"[!] {err}", file=sys.stderr)
            return 2
        ok, msg = verify_audit_trail(trail)
        print(("[OK] " if ok else "[FAIL] ") + msg)
        return 0 if ok else 1

    if not args.input or not args.format:
        print("[!] ssvc needs --input and --format (or use --verify to check a trail).",
              file=sys.stderr)
        return 2

    if args.refresh and args.offline:
        print("[!] --refresh and --offline contradict each other.", file=sys.stderr)
        return 2
    base = BASE_DIR if BASE_DIR is not None else Path(__file__).resolve().parent
    kev_path, cache_path, msf_path = resolve_data_paths(
        base, args.kev, args.epss_cache, args.msf)
    try:
        findings = PARSERS[args.format](args.input)
    except FileNotFoundError:
        print(f"[!] Input file not found: {args.input}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"[!] Could not parse {args.input} as {args.format}: {e}", file=sys.stderr)
        return 2
    if not findings:
        print(f"[!] No findings parsed from {args.input}.", file=sys.stderr)
        return 2
    try:
        kev, kev_version, kev_date, epss_cache, msf_map, msf_fb = load_engine(
            base, kev_path, cache_path, msf_path,
            refresh=args.refresh, offline=args.offline)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    fetch_epss_for(findings, epss_cache, cache_path, args.refresh, args.offline)
    enrich_findings(findings, kev, epss_cache, msf_map)
    ranked = rank(findings)

    mission_map, overrides = {}, {}
    if args.mission_file:
        data, err = _load_json_file(args.mission_file, "Mission file")
        if err:
            print(f"[!] {err}", file=sys.stderr)
            return 2
        if isinstance(data, dict):
            mission_map = {str(k): v for k, v in data.items()
                           if v in SSVC_MISSION_LEVELS}
    if args.decisions:
        data, err = _load_json_file(args.decisions, "Decisions file")
        if err:
            print(f"[!] {err}", file=sys.stderr)
            return 2
        if isinstance(data, dict):
            overrides = data
    results = ssvc_assess(ranked, mission=args.mission,
                          mission_map=mission_map, overrides=overrides)
    print_ssvc_table(results, kev_version, kev_date)

    input_sha = hashlib.sha256(Path(args.input).read_bytes()).hexdigest()
    if args.out:
        trail = build_audit_trail(results, Path(args.input).name, input_sha,
                                  kev_version, kev_date, epss_cache, msf_fb)
        try:
            outp = Path(args.out)
            outp.parent.mkdir(parents=True, exist_ok=True)
            outp.write_text(json.dumps(trail, indent=2), encoding="utf-8")
        except OSError as e:
            print(f"[!] Cannot write audit trail to {args.out}: {e}", file=sys.stderr)
            return 2
        print(f"[+] Audit trail written: {args.out} "
              f"(snapshot {trail['snapshot_hash'][:12]}...)")
    if args.html:
        try:
            hp = Path(args.html)
            hp.parent.mkdir(parents=True, exist_ok=True)
            write_ssvc_html(results, hp, kev_version, kev_date, Path(args.input).name)
        except OSError as e:
            print(f"[!] Cannot write HTML report to {args.html}: {e}", file=sys.stderr)
            return 2
        print(f"[+] SSVC HTML report written: {args.html}")
    if args.json:
        try:
            jp = Path(args.json)
            jp.parent.mkdir(parents=True, exist_ok=True)
            jp.write_text(json.dumps(results, indent=2), encoding="utf-8")
        except OSError as e:
            print(f"[!] Cannot write JSON to {args.json}: {e}", file=sys.stderr)
            return 2
        print(f"[+] SSVC decisions written: {args.json}")
    return 0


def cmd_enrich(argv=None):
    ap = argparse.ArgumentParser(
        prog="apo enrich",
        description="Enrich DefectDojo CE / OpenVAS CE findings with KEV + EPSS "
                    "+ Metasploit data (v" + VERSION + ")")
    ap.add_argument("--input", required=True, help="Findings file to enrich")
    ap.add_argument("--format", required=True,
                    choices=["nessus", "openvas", "defectdojo"],
                    help="Input format: nessus (CSV), openvas (CSV), "
                         "defectdojo (generic findings CSV)")
    ap.add_argument("--out", default=None,
                    help="Write enriched findings as a DefectDojo generic-import CSV")
    ap.add_argument("--json", default=None,
                    help="Write enriched findings as DefectDojo API-style JSON")
    ap.add_argument("--html", default=None,
                    help="Write an HTML report of the enriched findings "
                         "(v0.5: every apo command writes HTML + PDF)")
    add_engine_args(ap)
    args = ap.parse_args(argv)

    if args.refresh and args.offline:
        print("[!] --refresh and --offline contradict each other.", file=sys.stderr)
        return 2
    if not args.out and not args.json and not args.html:
        print("[!] enrich needs --out (CSV) or --json (or both).", file=sys.stderr)
        return 2
    base = BASE_DIR if BASE_DIR is not None else Path(__file__).resolve().parent
    kev_path, cache_path, msf_path = resolve_data_paths(
        base, args.kev, args.epss_cache, args.msf)
    parsers = dict(PARSERS)
    parsers["defectdojo"] = parse_defectdojo_csv
    try:
        findings = parsers[args.format](args.input)
    except FileNotFoundError:
        print(f"[!] Input file not found: {args.input}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"[!] Could not parse {args.input} as {args.format}: {e}", file=sys.stderr)
        return 2
    if not findings:
        print(f"[!] No findings parsed from {args.input}.", file=sys.stderr)
        return 2
    try:
        kev, kev_version, kev_date, epss_cache, msf_map, _fb = load_engine(
            base, kev_path, cache_path, msf_path,
            refresh=args.refresh, offline=args.offline)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    fetch_epss_for(findings, epss_cache, cache_path, args.refresh, args.offline)
    enrich_findings(findings, kev, epss_cache, msf_map)
    ranked = rank(findings)

    original_rows = {}
    if args.format == "defectdojo":
        with open(args.input, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                if not any(str(v or "").strip() for v in row.values()):
                    continue
                text = " ".join(str(row.get(c, "") or "") for c in
                                ("Title", "Description", "References"))
                cves = CVE_RE.findall(text)
                key = cves[0].upper() if cves else (row.get("Title", "") or "").strip()
                original_rows[key] = row
    print()
    print(f"Enriched {len(ranked)} finding(s) with KEV + EPSS + Metasploit data "
          f"(KEV catalog version {kev_version}).")
    counts = {t: sum(1 for f in ranked if f.tier == t) for t in ("P1", "P2", "P3", "P4")}
    print(f"Remapped severity: Critical {counts['P1']}  High {counts['P2']}  "
          f"Medium {counts['P3']}  Low {counts['P4']} "
          "(from P1-P4; original severity is kept in the description).")
    if args.out:
        try:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            write_defectdojo_csv(ranked, op, original_rows)
        except OSError as e:
            print(f"[!] Cannot write CSV to {args.out}: {e}", file=sys.stderr)
            return 2
        print(f"[+] DefectDojo CSV written: {args.out} "
              "(import it via DefectDojo > Import Scan Results > Generic Findings Import)")
    if args.json:
        try:
            jp = Path(args.json)
            jp.parent.mkdir(parents=True, exist_ok=True)
            write_defectdojo_json(ranked, jp)
        except OSError as e:
            print(f"[!] Cannot write JSON to {args.json}: {e}", file=sys.stderr)
            return 2
        print(f"[+] DefectDojo API-style JSON written: {args.json}")
    if args.html:
        try:
            hp = Path(args.html)
            hp.parent.mkdir(parents=True, exist_ok=True)
            write_html(ranked, hp, kev_version, kev_date, Path(args.input).name)
        except OSError as e:
            print(f"[!] Cannot write HTML report to {args.html}: {e}", file=sys.stderr)
            return 2
        print(f"[+] Enriched HTML report written: {args.html}")
    print()
    return 0


def cmd_audit(argv=None):
    ap = argparse.ArgumentParser(
        prog="apo audit",
        description="Small-network / MSP audit from an Nmap XML (v" + VERSION + "). "
                    "Reads the XML you provide — it never scans anything itself.")
    ap.add_argument("--input", required=True,
                    help="Nmap XML output (-oX, -sV with version detection)")
    ap.add_argument("--client", required=True, help="Client name (for tracking)")
    ap.add_argument("--clients", default=DEFAULT_CLIENTS_PATH,
                    help="Visit store JSON (default: data/clients.json)")
    ap.add_argument("--company", default=None,
                    help="Your company name for the white-label report "
                         "(default: the client name)")
    ap.add_argument("--risks", default=DEFAULT_RISKS_PATH,
                    help="Service-risk knowledge base JSON "
                         "(default: data/service-risks.json)")
    ap.add_argument("--html", default=None, help="Write the white-label client HTML report")
    ap.add_argument("--json", default=None, help="Write the audit results as JSON")
    add_engine_args(ap)
    args = ap.parse_args(argv)

    if args.refresh and args.offline:
        print("[!] --refresh and --offline contradict each other.", file=sys.stderr)
        return 2
    base = BASE_DIR if BASE_DIR is not None else Path(__file__).resolve().parent
    kev_path, cache_path, msf_path = resolve_data_paths(
        base, args.kev, args.epss_cache, args.msf)
    risks_path = Path(args.risks) if Path(args.risks).is_absolute() else base / args.risks
    try:
        risks = load_service_risks(risks_path)
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as e:
        print(f"[!] Cannot load service-risk knowledge base at {risks_path}: {e}",
              file=sys.stderr)
        return 2
    try:
        hosts = parse_nmap_services(args.input)
    except FileNotFoundError:
        print(f"[!] Input file not found: {args.input}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"[!] Could not parse {args.input} as Nmap XML: {e}", file=sys.stderr)
        return 2
    audit_findings = audit_services(hosts, risks)

    # CVE findings from the same XML (vulners NSE), ranked as usual.
    try:
        cve_findings = parse_nmap_xml(args.input)
    except Exception:
        cve_findings = []
    ranked = []
    kev_version, kev_date = "?", "?"
    if cve_findings:
        try:
            kev, kev_version, kev_date, epss_cache, msf_map, _fb = load_engine(
                base, kev_path, cache_path, msf_path,
                refresh=args.refresh, offline=args.offline)
        except ValueError as e:
            print(f"[!] {e}", file=sys.stderr)
            return 2
        fetch_epss_for(cve_findings, epss_cache, cache_path, args.refresh, args.offline)
        enrich_findings(cve_findings, kev, epss_cache, msf_map)
        ranked = rank(cve_findings)

    open_ports = sum(len(h["ports"]) for h in hosts)
    summary = {
        "hosts": len(hosts), "open_ports": open_ports,
        "exposed": sum(1 for a in audit_findings if a["category"] == "exposed-service"),
        "outdated": sum(1 for a in audit_findings if a["category"] == "outdated-service"),
        "default_credential_flags": sum(
            1 for a in audit_findings if a["category"] == "default-credential-risk"),
        "p1": sum(1 for f in ranked if f.tier == "P1"),
        "p2": sum(1 for f in ranked if f.tier == "P2"),
        "p3": sum(1 for f in ranked if f.tier == "P3"),
        "p4": sum(1 for f in ranked if f.tier == "P4"),
    }
    store_path = Path(args.clients) if Path(args.clients).is_absolute() else base / args.clients
    store = load_clients_store(store_path)
    visit, previous = record_visit(store, args.client, summary)
    save_clients_store(store_path, store)

    print()
    print(f"Network audit — {args.client}  (apo v{VERSION})")
    print(f"Hosts checked: {summary['hosts']}  |  Open ports: {open_ports}")
    print(f"Exposed services: {summary['exposed']}  |  Outdated services: "
          f"{summary['outdated']}  |  Default-credential flags: "
          f"{summary['default_credential_flags']}")
    print(f"CVE findings: P1 {summary['p1']}  P2 {summary['p2']}  "
          f"P3 {summary['p3']}  P4 {summary['p4']}")
    delta = visit_delta(visit, previous)
    if delta is None:
        print("First visit recorded for this client.")
    else:
        print(f"Since the last visit: P1 {delta['p1']:+d}, exposed "
              f"{delta['exposed']:+d}, outdated {delta['outdated']:+d}.")
    for a in audit_findings:
        print(f"  [{a['severity'].upper()}] {a['title']} — {a['host']}:{a['port']}")
    if ranked:
        top = ranked[0]
        print(f"Next action: fix {top.cve or top.title} first "
              f"({tier_label(top.tier)}).")
    for line in textwrap.wrap(
            "Note: default-credential findings are flags only — no password "
            "was tried. This audit reads the Nmap XML you provided; it never "
            "scans anything itself.",
            width=shutil.get_terminal_size(fallback=(120, 24)).columns):
        print(line)
    print()
    company = args.company or args.client
    if args.html:
        try:
            hp = Path(args.html)
            hp.parent.mkdir(parents=True, exist_ok=True)
            write_audit_html(audit_findings, ranked, hosts, visit, previous,
                             hp, company, args.client, Path(args.input).name)
        except OSError as e:
            print(f"[!] Cannot write HTML report to {args.html}: {e}", file=sys.stderr)
            return 2
        print(f"[+] Client report written: {args.html}")
    if args.json:
        try:
            jp = Path(args.json)
            jp.parent.mkdir(parents=True, exist_ok=True)
            jp.write_text(json.dumps({
                "client": args.client, "visit": visit,
                "previous_visit": previous,
                "audit_findings": audit_findings,
                "ranked_cves": [{
                    "rank": i, "priority": tier_label(f.tier), "cve": f.cve or None,
                    "title": f.title, "host": f.host, "port": f.port,
                    "epss": f.epss if f.epss_known else None,
                    "in_kev": f.in_kev, "kev_due_date": f.kev_due or None,
                    "metasploit_module": f.msf_module or None,
                } for i, f in enumerate(ranked, 1)],
            }, indent=2), encoding="utf-8")
        except OSError as e:
            print(f"[!] Cannot write JSON to {args.json}: {e}", file=sys.stderr)
            return 2
        print(f"[+] Audit JSON written: {args.json}")
    return 0


SUBCOMMANDS = ("prioritize", "audit", "enrich", "ssvc")
_COMMANDS = {"prioritize": cmd_prioritize, "audit": cmd_audit,
             "enrich": cmd_enrich, "ssvc": cmd_ssvc}


def main(argv=None):
    """Dispatch: a subcommand name runs that mode; anything else (or
    nothing) runs the legacy prioritize mode, unchanged from v0.2."""
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] in SUBCOMMANDS:
        return _COMMANDS[argv[0]](argv[1:])
    return cmd_prioritize(argv)


if __name__ == "__main__":
    sys.exit(main())
