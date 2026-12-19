#!/usr/bin/env python3
"""Detection-only per-CVE triage for Cisco ASA / FTD CVE-2026-131524
(CVSS 3.1 10.0, exploited since November 2026, CISA KEV due 2026-12-19)
and the four December SSL VPN siblings CVE-2026-131525/26/27/29.

The September 2026 hardening builds close CVE-2026-131524 only. The
December builds close all five. Seven ASA hot fix builds numbered above
the fixed release are still affected. This tool grades version and
configuration precondition separately, per CVE, and never sends crafted
HTTP at the VPN web server: remote mode is one plain GET of the portal
page, local modes parse `show version` / running-config text you supply.
"""
import argparse
import json
import re
import ssl
import sys
import urllib.request
import urllib.error

CVES = ["CVE-2026-131524", "CVE-2026-131525", "CVE-2026-131526",
        "CVE-2026-131527", "CVE-2026-131529"]
SIBLINGS = CVES[1:]

# September 2026 hardening first-fixed builds: close CVE-2026-131524 only.
ASA_SEPT = {(9, 16): (9, 16, 4, 103), (9, 18): (9, 18, 4, 94),
            (9, 20): (9, 20, 4, 49), (9, 22): (9, 22, 3, 26),
            (9, 23): (9, 23, 1, 47), (9, 24): (9, 24, 1, 26)}
# December 2026 builds: close all five.
ASA_DEC = {(9, 20): (9, 20, 4, 54), (9, 22): (9, 22, 3, 50),
           (9, 24): (9, 24, 10, 3)}
# Hot fix builds Cisco lists as affected although their numbers sit above
# the fixed release. A plain >= comparison grades every one of these
# PATCHED. They are not.
ASA_AFFECTED_HOTFIX = {(9, 18, 4, 135), (9, 20, 4, 235), (9, 22, 3, 191),
                       (9, 23, 1, 195), (9, 23, 1, 211), (9, 24, 1, 155),
                       (9, 24, 1, 221)}
ASA_NO_FIX_TRAINS = {(9, 19)}

FTD_SEPT = {(7, 0): (7, 0, 10), (7, 2): (7, 2, 12), (7, 4): (7, 4, 8),
            (7, 6): (7, 6, 6), (7, 7): (7, 7, 13), (10, 0): (10, 0, 2),
            (10, 1): (10, 1, 0)}
# December hot fixes (base, suffix letter, suffix number) and the first
# plain full release expected to carry the sibling fixes (Jan 2027 for
# 7.4.13 / 7.6.11; inferred from the hot fix base for 10.1.2).
FTD_DEC_HOTFIX = {(7, 4): ((7, 4, 12), "HZ", 3),
                  (7, 6): ((7, 6, 10), "ES", 1),
                  (10, 1): ((10, 1, 1), None, 1)}  # 10.1.1-E-1 or -F-2
FTD_DEC_FULL = {(7, 4): (7, 4, 13), (7, 6): (7, 6, 11), (10, 1): (10, 1, 2)}
FTD_NO_FIX_TRAINS = {(7, 3)}


def parse_version(text):
    """Return ((major, minor, patch, build), suffix_letter, suffix_num)."""
    if not text:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?"
                  r"(?:-([A-Za-z]+)-(\d+))?", str(text).strip())
    if not m:
        return None
    parts = tuple(int(g) if g else 0 for g in m.groups()[:4])
    return parts, (m.group(5).upper() if m.group(5) else None), \
        (int(m.group(6)) if m.group(6) else None)


def fmt(parts):
    return ".".join(str(p) for p in parts).rstrip(".0") \
        if parts[3] == 0 and parts[2] != 0 else ".".join(str(p) for p in parts)


def grade_asa(parts):
    """Version-only verdicts: dict cve -> (verdict, note)."""
    train = parts[:2]
    if parts in ASA_AFFECTED_HOTFIX:
        note = ("affected hot fix build: numbered above the fixed release "
                "and still listed vulnerable by Cisco; install the listed "
                "fixed release even though its number looks lower")
        return {c: ("VULNERABLE", note) for c in CVES}
    if train in ASA_NO_FIX_TRAINS:
        note = "no fixed release on this train; migrate to a fixed train"
        return {c: ("VULNERABLE", note) for c in CVES}
    if train < (9, 16):
        note = ("train older than 9.16; migrate (September floor is "
                "9.16.4.103, December all-five trains are 9.20/9.22/9.24)")
        return {c: ("VULNERABLE", note) for c in CVES}
    if train not in ASA_SEPT:
        note = ("train not in Cisco's September/December tables; check the "
                "Cisco Software Checker, do not assume safe")
        return {c: ("UNKNOWN", note) for c in CVES}
    # Interim builds carry high fourth components and are branched
    # separately; only the exact listed builds are known-good there.
    if parts[3] >= 100 and parts != ASA_SEPT[train]:
        note = ("interim/hot fix build number; Cisco lists some such "
                "builds as affected above the fixed release, so this "
                "needs the Cisco Software Checker, not a >= comparison")
        return {c: ("UNKNOWN", note) for c in CVES}
    dec = ASA_DEC.get(train)
    if dec and parts >= dec:
        return {c: ("PATCHED", "at/above December build %s" % fmt(dec))
                for c in CVES}
    if parts >= ASA_SEPT[train]:
        out = {CVES[0]: ("PATCHED",
                         "at/above September build %s" % fmt(ASA_SEPT[train]))}
        if dec:
            note = ("September build closes CVE-2026-131524 only; "
                    "siblings need December build %s" % fmt(dec))
        else:
            note = ("September build closes CVE-2026-131524 only; no "
                    "December build on this train, migrate to "
                    "9.20.4.54 / 9.22.3.50 / 9.24.10.3 for the siblings")
        for c in SIBLINGS:
            out[c] = ("VULNERABLE", note)
        return out
    note = "below September fixed build %s" % fmt(ASA_SEPT[train])
    return {c: ("VULNERABLE", note) for c in CVES}


def grade_ftd(parts, suffix, suffix_num):
    train = parts[:2]
    base = parts[:3]
    if train in FTD_NO_FIX_TRAINS:
        note = "no fixed release on this train; migrate to a fixed train"
        return {c: ("VULNERABLE", note) for c in CVES}
    if train < (7, 0):
        note = "train older than 7.0; migrate to a fixed train"
        return {c: ("VULNERABLE", note) for c in CVES}
    if train not in FTD_SEPT:
        note = ("train not in Cisco's September/December tables; check the "
                "Cisco Software Checker, do not assume safe")
        return {c: ("UNKNOWN", note) for c in CVES}
    if train in FTD_DEC_HOTFIX:
        hf_base, hf_letter, hf_num = FTD_DEC_HOTFIX[train]
        if base >= FTD_DEC_FULL[train]:
            return {c: ("PATCHED",
                        "at/above %s (first plain release carrying the "
                        "December fixes; inferred for 10.1.2)"
                        % fmt(FTD_DEC_FULL[train] + (0,))) for c in CVES}
        if base == hf_base and suffix and suffix_num is not None:
            if train == (10, 1):
                ok = (suffix == "E" and suffix_num >= 1) or \
                     (suffix == "F" and suffix_num >= 2)
                label = "10.1.1-F-2 (Secure Firewall 200 Series) / 10.1.1-E-1"
            else:
                ok = suffix == hf_letter and suffix_num >= hf_num
                label = "%s-%s-%d" % (fmt(hf_base + (0,)), hf_letter, hf_num)
            if ok:
                return {c: ("PATCHED", "December hot fix %s applied" % label)
                        for c in CVES}
            note = ("hot fix below December level %s; siblings still open"
                    % label)
            out = {CVES[0]: ("PATCHED", "at/above September build %s"
                             % fmt(FTD_SEPT[train] + (0,)))}
            for c in SIBLINGS:
                out[c] = ("VULNERABLE", note)
            return out
    if base >= FTD_SEPT[train]:
        out = {CVES[0]: ("PATCHED", "at/above September build %s"
                         % fmt(FTD_SEPT[train] + (0,)))}
        if train in FTD_DEC_HOTFIX:
            hf_base, hf_letter, hf_num = FTD_DEC_HOTFIX[train]
            if train == (10, 1):
                label = "hot fix 10.1.1-F-2 / 10.1.1-E-1"
            else:
                label = "hot fix %s-%s-%d" % (fmt(hf_base + (0,)),
                                              hf_letter, hf_num)
            note = ("September level closes CVE-2026-131524 only; "
                    "siblings need December %s" % label)
        else:
            note = ("September level closes CVE-2026-131524 only; no "
                    "December build on this train, migrate for the siblings")
        for c in SIBLINGS:
            out[c] = ("VULNERABLE", note)
        return out
    note = "below September fixed build %s" % fmt(FTD_SEPT[train] + (0,))
    return {c: ("VULNERABLE", note) for c in CVES}


def parse_config(text):
    """Extract VPN preconditions from ASA/FTD running-config text."""
    ssl_vpn = ikev2 = interactive = False
    signals = []
    aaa_protocols = {}
    for m in re.finditer(r"^aaa-server\s+(\S+)\s+protocol\s+(\S+)",
                         text, re.M | re.I):
        aaa_protocols[m.group(1)] = m.group(2).lower()
    in_webvpn = False
    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"webvpn\s*$", stripped):
            in_webvpn = True
            continue
        if line and not line[0].isspace():
            in_webvpn = False
        if in_webvpn and re.match(r"enable\s+\S+", stripped):
            ssl_vpn = True
            signals.append("webvpn enable (%s)" % stripped)
        m = re.match(r"crypto ikev2 enable\s+(\S+).*client-services",
                     stripped)
        if m:
            ikev2 = True
            signals.append("crypto ikev2 enable %s client-services"
                           % m.group(1))
        m = re.search(r"authentication-server-group\s+(?:\(\S+\)\s+)?(\S+)",
                      stripped)
        if m:
            group = m.group(1)
            proto = aaa_protocols.get(group)
            if group.upper() == "LOCAL" or proto in ("ldap", "radius"):
                interactive = True
                signals.append("interactive auth via %s%s"
                               % (group, " (%s)" % proto if proto else ""))
    return {"ssl_vpn": ssl_vpn, "ikev2_client_services": ikev2,
            "interactive_auth": interactive, "signals": signals,
            "config_seen": True}


def combine(version_verdicts, exposure):
    """Fold configuration precondition into per-CVE verdicts.

    exposure: dict from parse_config, or None when unknown. A vulnerable
    version with the precondition absent is NOT_EXPOSED, never PATCHED:
    enabling the feature later re-opens it.
    """
    out = {}
    for cve, (verdict, note) in version_verdicts.items():
        if verdict != "VULNERABLE" or exposure is None:
            out[cve] = {"verdict": verdict, "note": note,
                        "exposure": "unknown" if exposure is None
                        else "n/a"}
            continue
        if cve == CVES[0]:
            exposed = exposure["ssl_vpn"] or \
                exposure["ikev2_client_services"]
            need = "SSL VPN or IKEv2 client services"
        else:
            exposed = exposure["ssl_vpn"] and exposure["interactive_auth"]
            need = "SSL VPN with an interactive-auth (LDAP/RADIUS/LOCAL) tunnel group"
        if exposed:
            out[cve] = {"verdict": "VULNERABLE", "exposure": "exposed",
                        "note": note + "; precondition present (%s)" % need}
        else:
            out[cve] = {"verdict": "NOT_EXPOSED", "exposure": "not-exposed",
                        "note": note + "; version vulnerable but %s not "
                        "found in config" % need}
    return out


def grade(product, version_text, exposure=None):
    product = (product or "").lower()
    if product in ("fmc", "secure fmc", "firepower management center"):
        return {"product": "fmc", "version": version_text,
                "overall": "NOT_APPLICABLE",
                "cve_verdicts": {c: {"verdict": "NOT_APPLICABLE",
                                     "note": "Secure FMC is not affected",
                                     "exposure": "n/a"} for c in CVES}}
    parsed = parse_version(version_text)
    if not parsed or product not in ("asa", "ftd"):
        return {"product": product or "unknown", "version": version_text,
                "overall": "UNKNOWN",
                "cve_verdicts": {c: {"verdict": "UNKNOWN",
                                     "note": "could not parse product/version; "
                                     "use --product asa|ftd --version X",
                                     "exposure": "unknown"} for c in CVES}}
    parts, suffix, suffix_num = parsed
    vv = grade_asa(parts) if product == "asa" \
        else grade_ftd(parts, suffix, suffix_num)
    cve_verdicts = combine(vv, exposure)
    verdicts = [v["verdict"] for v in cve_verdicts.values()]
    if "VULNERABLE" in verdicts:
        overall = "VULNERABLE"
    elif "UNKNOWN" in verdicts:
        overall = "UNKNOWN"
    elif "NOT_EXPOSED" in verdicts:
        overall = "NOT_EXPOSED"
    else:
        overall = "PATCHED"
    return {"product": product, "version": str(version_text),
            "overall": overall, "cve_verdicts": cve_verdicts,
            "exposure": exposure}


def parse_show_version(text):
    """Pull (product, version) out of `show version` output."""
    low = text.lower()
    if "management center" in low and "threat defense" not in low:
        product = "fmc"
    elif "threat defense" in low or "firepower" in low:
        product = "ftd"
    elif "adaptive security appliance" in low or "asa" in low:
        product = "asa"
    else:
        product = None
    m = re.search(r"[Vv]ersion\s+(\d+\.\d+(?:\.\d+){0,2}(?:-[A-Za-z]+-\d+)?)",
                  text)
    if not m:
        m = re.search(r"(\d+\.\d+\.\d+(?:\.\d+)?(?:-[A-Za-z]+-\d+)?)", text)
    return product, (m.group(1) if m else None)


def probe_url(url, timeout=10):
    """One plain GET of the VPN portal. No crafted HTTP, no handshake
    payloads, no login attempt. Portal markers imply SSL VPN is on;
    the version is almost never disclosed, so it stays UNKNOWN."""
    base = url.rstrip("/")
    targets = [base + "/+CSCOE+/logon.html", base + "/"]
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    markers, status, version = [], None, None
    for target in targets:
        req = urllib.request.Request(
            target, headers={"User-Agent": "cisco-asa-ftd-scanner"})
        try:
            with urllib.request.urlopen(req, timeout=timeout,
                                        context=ctx) as resp:
                status = resp.status
                body = resp.read(65536).decode("utf-8", "replace")
                server = resp.headers.get("Server", "")
        except urllib.error.HTTPError as e:
            status = e.code
            body = e.read(65536).decode("utf-8", "replace")
            server = e.headers.get("Server", "") if e.headers else ""
        except Exception as e:  # DNS, TLS, refused: report, never guess
            return {"url": url, "overall": "UNKNOWN", "error": str(e),
                    "cve_verdicts": {c: {"verdict": "UNKNOWN",
                                         "note": "portal probe failed",
                                         "exposure": "unknown"}
                                     for c in CVES}}
        for marker in ("CSCOE", "webvpn", "AnyConnect", "Secure Client",
                       "Cisco"):
            if marker.lower() in body.lower() or \
                    marker.lower() in server.lower():
                markers.append(marker)
        m = re.search(r"(?:ASA|FTD)[^\d]{0,20}(\d+\.\d+\.\d+(?:\.\d+)?)",
                      body)
        if m:
            version = m.group(1)
        if markers:
            break
    exposure = None
    if markers:
        exposure = {"ssl_vpn": True, "ikev2_client_services": False,
                    "interactive_auth": False,
                    "signals": ["portal markers: %s" % ", ".join(markers)],
                    "config_seen": False}
    result = {"url": url, "http_status": status, "markers": markers,
              "version_disclosed": version}
    if version:
        result.update(grade("asa", version, exposure))
    else:
        result["overall"] = "UNKNOWN"
        result["cve_verdicts"] = {
            c: {"verdict": "UNKNOWN",
                "note": "portal reachable, version not disclosed; grade "
                        "from show version / running-config instead",
                "exposure": "ssl-vpn-portal-present" if markers
                else "unknown"} for c in CVES}
    return result


def print_result(r):
    label = r.get("host") or r.get("url") or \
        "%s %s" % (r.get("product"), r.get("version"))
    print("%s: %s" % (label, r["overall"]))
    for cve in CVES:
        v = r["cve_verdicts"][cve]
        print("  %s %-14s %s" % (cve, v["verdict"], v["note"]))
    if r.get("error"):
        print("  error: %s" % r["error"])


def exit_code(results):
    verdicts = [v["verdict"] for r in results
                for v in r["cve_verdicts"].values()]
    if "VULNERABLE" in verdicts:
        return 1
    if "UNKNOWN" in verdicts:
        return 2
    return 0


TABLE = """CVE-2026-131524 (10.0, exploited, KEV due 2026-12-19): September builds
  ASA 9.16.4.103 / 9.18.4.94 / 9.20.4.49 / 9.22.3.26 / 9.23.1.47 / 9.24.1.26
  FTD 7.0.10 / 7.2.12 / 7.4.8 / 7.6.6 / 7.7.13 / 10.0.2 / 10.1.0
  ASA 9.19 and FTD 7.3: vulnerable, no fixed release, migrate.
  Affected hot fixes above the fixed number: ASA 9.18.4.135, 9.20.4.235,
  9.22.3.191, 9.23.1.195, 9.23.1.211, 9.24.1.155, 9.24.1.221.
All five (adds CVE-2026-131525 7.4 / 131527 6.8 / 131526 5.3 / 131529 5.3):
  ASA 9.20.4.54 / 9.22.3.50 / 9.24.10.3
  FTD hot fix 7.4.12-HZ-3 / 7.6.10-ES-1 / 10.1.1-F-2 / 10.1.1-E-1
Preconditions: 131524 needs SSL VPN or IKEv2 client services; the four
siblings need SSL VPN plus a tunnel group on interactive auth
(LDAP/RADIUS/LOCAL) only. Secure FMC is not affected. No workaround."""


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Detection-only Cisco ASA/FTD CVE-2026-131524 triage")
    ap.add_argument("--product", choices=["asa", "ftd", "fmc"])
    ap.add_argument("--version")
    ap.add_argument("--show-version", metavar="FILE")
    ap.add_argument("--config", metavar="FILE",
                    help="running-config text for precondition checks")
    ap.add_argument("--url")
    ap.add_argument("--inventory-json", metavar="FILE")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if args.list:
        print(TABLE)
        return 0
    exposure = None
    if args.config:
        with open(args.config) as f:
            exposure = parse_config(f.read())
    results = []
    if args.inventory_json:
        with open(args.inventory_json) as f:
            fleet = json.load(f)
        for item in fleet:
            exp = exposure
            if any(k in item for k in ("ssl_vpn", "ikev2", "interactive")):
                exp = {"ssl_vpn": bool(item.get("ssl_vpn")),
                       "ikev2_client_services": bool(item.get("ikev2")),
                       "interactive_auth": bool(item.get("interactive")),
                       "signals": [], "config_seen": True}
            r = grade(item.get("product"), item.get("version"), exp)
            r["host"] = item.get("host")
            results.append(r)
    elif args.url:
        results.append(probe_url(args.url))
    elif args.show_version:
        with open(args.show_version) as f:
            product, version = parse_show_version(f.read())
        results.append(grade(args.product or product, version, exposure))
    elif args.version:
        if not args.product:
            ap.error("--version needs --product asa|ftd|fmc")
        results.append(grade(args.product, args.version, exposure))
    else:
        ap.error("one of --version, --show-version, --url, "
                 "--inventory-json, --list is required")
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print_result(r)
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
