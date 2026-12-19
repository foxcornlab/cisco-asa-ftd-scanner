import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cisco_asa_ftd_scanner import (  # noqa: E402
    grade, parse_config, parse_show_version, probe_url, main, CVES)

SIB = CVES[1:]


def verdicts(r):
    return {c: r["cve_verdicts"][c]["verdict"] for c in CVES}


def test_asa_september_trap():
    r = grade("asa", "9.20.4.49")
    assert verdicts(r)[CVES[0]] == "PATCHED"
    assert all(verdicts(r)[c] == "VULNERABLE" for c in SIB)
    assert r["overall"] == "VULNERABLE"


def test_asa_december_all_fixed():
    for v in ("9.20.4.54", "9.22.3.50", "9.24.10.3", "9.20.4.55"):
        r = grade("asa", v)
        assert all(x == "PATCHED" for x in verdicts(r).values()), v


def test_asa_below_september():
    r = grade("asa", "9.20.4.48")
    assert all(x == "VULNERABLE" for x in verdicts(r).values())


def test_asa_affected_hotfix_above_fixed_number():
    for v in ("9.18.4.135", "9.20.4.235", "9.22.3.191", "9.23.1.195",
              "9.23.1.211", "9.24.1.155", "9.24.1.221"):
        r = grade("asa", v)
        assert verdicts(r)[CVES[0]] == "VULNERABLE", v


def test_asa_unknown_interim_build():
    r = grade("asa", "9.20.4.150")
    assert all(x == "UNKNOWN" for x in verdicts(r).values())


def test_asa_916_september_exact():
    r = grade("asa", "9.16.4.103")
    assert verdicts(r)[CVES[0]] == "PATCHED"
    assert all(verdicts(r)[c] == "VULNERABLE" for c in SIB)


def test_asa_no_fix_and_old_trains():
    assert verdicts(grade("asa", "9.19.1.42"))[CVES[0]] == "VULNERABLE"
    assert verdicts(grade("asa", "9.14.4.1"))[CVES[0]] == "VULNERABLE"
    assert verdicts(grade("asa", "9.18.4.94"))[CVES[0]] == "PATCHED"


def test_asa_unlisted_train_unknown():
    assert verdicts(grade("asa", "9.21.1.1"))[CVES[0]] == "UNKNOWN"
    assert verdicts(grade("asa", "9.25.1.1"))[CVES[0]] == "UNKNOWN"


def test_asa_924_between_builds():
    r = grade("asa", "9.24.1.26")
    assert verdicts(r)[CVES[0]] == "PATCHED"
    assert all(verdicts(r)[c] == "VULNERABLE" for c in SIB)
    r = grade("asa", "9.24.10.2")
    assert verdicts(r)[CVES[0]] == "PATCHED"
    assert all(verdicts(r)[c] == "VULNERABLE" for c in SIB)


def test_ftd_september_and_december():
    r = grade("ftd", "7.4.8")
    assert verdicts(r)[CVES[0]] == "PATCHED"
    assert all(verdicts(r)[c] == "VULNERABLE" for c in SIB)
    r = grade("ftd", "7.4.12-HZ-3")
    assert all(x == "PATCHED" for x in verdicts(r).values())
    r = grade("ftd", "7.6.10-ES-1")
    assert all(x == "PATCHED" for x in verdicts(r).values())
    r = grade("ftd", "10.1.1-E-1")
    assert all(x == "PATCHED" for x in verdicts(r).values())
    r = grade("ftd", "10.1.1-F-2")
    assert all(x == "PATCHED" for x in verdicts(r).values())


def test_ftd_plain_hotfix_base_not_enough():
    for v in ("7.4.12", "7.4.12-HZ-2", "7.6.10", "10.1.0", "10.1.1"):
        r = grade("ftd", v)
        assert verdicts(r)[CVES[0]] == "PATCHED", v
        assert all(verdicts(r)[c] == "VULNERABLE" for c in SIB), v


def test_ftd_below_and_no_fix():
    assert verdicts(grade("ftd", "7.4.7"))[CVES[0]] == "VULNERABLE"
    assert verdicts(grade("ftd", "7.3.1"))[CVES[0]] == "VULNERABLE"
    assert verdicts(grade("ftd", "7.0.10"))[CVES[0]] == "PATCHED"
    assert verdicts(grade("ftd", "7.5.1"))[CVES[0]] == "UNKNOWN"
    assert verdicts(grade("ftd", "7.4.13"))[CVES[0]] == "PATCHED"
    assert all(x == "PATCHED"
               for x in verdicts(grade("ftd", "7.4.13")).values())


def test_fmc_not_applicable():
    r = grade("fmc", "7.4.2")
    assert r["overall"] == "NOT_APPLICABLE"


CONFIG_EXPOSED = """
aaa-server LDAP-SRV protocol ldap
webvpn
 enable outside
tunnel-group RA general-attributes
 authentication-server-group LDAP-SRV
"""

CONFIG_CERT_ONLY = """
webvpn
 enable outside
tunnel-group RA general-attributes
 authentication-server-group SAML-IDP
"""

CONFIG_NO_VPN = """
interface GigabitEthernet0/0
 nameif outside
"""


def test_config_parsing():
    e = parse_config(CONFIG_EXPOSED)
    assert e["ssl_vpn"] and e["interactive_auth"]
    e = parse_config(CONFIG_CERT_ONLY)
    assert e["ssl_vpn"] and not e["interactive_auth"]
    e = parse_config("crypto ikev2 enable outside client-services port 443\n")
    assert e["ikev2_client_services"] and not e["ssl_vpn"]


def test_precondition_separates_verdicts():
    # Vulnerable version, no VPN feature: NOT_EXPOSED, never PATCHED.
    r = grade("asa", "9.20.4.40", parse_config(CONFIG_NO_VPN))
    assert all(x == "NOT_EXPOSED" for x in verdicts(r).values())
    # SSL VPN with SAML only: 131524 exposed, siblings not.
    r = grade("asa", "9.20.4.40", parse_config(CONFIG_CERT_ONLY))
    assert verdicts(r)[CVES[0]] == "VULNERABLE"
    assert all(verdicts(r)[c] == "NOT_EXPOSED" for c in SIB)
    # Interactive auth: everything exposed.
    r = grade("asa", "9.20.4.40", parse_config(CONFIG_EXPOSED))
    assert all(x == "VULNERABLE" for x in verdicts(r).values())
    # IKEv2 only: 131524 exposed, siblings need SSL VPN.
    r = grade("asa", "9.20.4.40",
              parse_config("crypto ikev2 enable outside client-services "
                           "port 443\n"))
    assert verdicts(r)[CVES[0]] == "VULNERABLE"
    assert all(verdicts(r)[c] == "NOT_EXPOSED" for c in SIB)


def test_show_version_parsing():
    p, v = parse_show_version(
        "Cisco Adaptive Security Appliance Software Version 9.20.4.54\n")
    assert (p, v) == ("asa", "9.20.4.54")
    p, v = parse_show_version(
        "Cisco Firepower Threat Defense for VMWare Software Version 7.4.12\n")
    assert (p, v) == ("ftd", "7.4.12")


class Portal(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html>Cisco Secure Client webvpn logon CSCOE</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_probe_url_mock_portal():
    srv = HTTPServer(("127.0.0.1", 0), Portal)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        r = probe_url("http://127.0.0.1:%d" % srv.server_port)
    finally:
        srv.shutdown()
    assert r["overall"] == "UNKNOWN"  # version not disclosed, no guessing
    assert r["markers"]


def test_cli_exit_codes():
    assert main(["--product", "asa", "--version", "9.20.4.54"]) == 0
    assert main(["--product", "asa", "--version", "9.20.4.49"]) == 1
    assert main(["--product", "asa", "--version", "9.21.1.1"]) == 2
    assert main(["--list"]) == 0
    assert main(["--product", "ftd", "--version", "7.4.12-HZ-3",
                 "--json"]) == 0
