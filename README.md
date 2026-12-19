# `cisco-asa-ftd-scanner`

Detection-only per-`CVE` triage for the `Cisco Secure Firewall ASA` / `FTD` `VPN` web server flaws disclosed `2026-12-16`: `CVE-2026-131524` (`CVSS 3.1 10.0`, heap overflow, unauthenticated root `RCE`, exploited since `November 2026`, `CISA KEV` due `2026-12-19`) and the four `SSL VPN` siblings disclosed beside it, `CVE-2026-131525` / `CVE-2026-131526` / `CVE-2026-131527` / `CVE-2026-131529`. The `September 2026` hardening builds close the `10.0` only. The `December` builds close all five. Seven `ASA` hot fix builds numbered above the fixed release are still affected. This scanner grades every device against all five `CVE`s separately, and grades version and configuration precondition separately, so `9.20.4.49` with `SSL VPN` reads `CVE-2026-131524 PATCHED` / siblings `VULNERABLE` instead of one false patched verdict, and `9.20.4.235` reads `VULNERABLE` even though its number beats the fixed `9.20.4.54`. Nothing here sends crafted `HTTP`, chunked requests, or a `Secure Client` init handshake at the `VPN` web server, and nothing logs in.

## `What it checks`

* `CVE-2026-131524` — heap-based buffer overflow (`CWE-122`, improper handling of an internal buffer) in the `VPN` web server shared by `ASA` and `FTD` software. Unauthenticated crafted `HTTP` reloads the device or runs code as root. `CVSS 3.1 10.0`, `Cisco` bug `CSCwu17860`, advisory `cisco-sa-asaftd-vpn-rce-r4rHZ4QV` published `2026-12-16 16:00 GMT`. `Cisco PSIRT` became aware of active exploitation in `November 2026`; the fix had already shipped, undisclosed, in the `September 16` hardening release. `CISA KEV 2026-12-16`, federal due date `2026-12-19`, forensic triage required. No workaround, no public `PoC` reported as of `2026-12-17`, and `Cisco` published no `IOC`s. Exposed only when `SSL VPN` (`webvpn` / `enable <interface>`) or `IKEv2` remote access `VPN` with client services (`crypto ikev2 enable <interface> client-services port <port>`) is on. `Secure FMC` is not affected.
* `CVE-2026-131525` (`7.4`) — stale authentication handle after a rejected password lets an unauthenticated attacker establish a `VPN` session. `CVE-2026-131527` (`6.8`) — hijack of another user's incomplete `SSL VPN` login. `CVE-2026-131529` (`5.3`) — hijack of a pending `VPN` session. `CVE-2026-131526` (`5.3`) — cancel another user's password / `MFA` challenge, a login denial of service. Advisory `cisco-sa-asaftd-authbypass-h79qD82x`, credited to researchers at `Armadin` and `watchTowr`; `Cisco` is not aware of exploitation. Exposed only when `SSL VPN` is on **and** at least one tunnel group uses exclusively an interactive follow-up authentication method (`LDAP`, `RADIUS`, or `LOCAL`). `SAML 2.0` `SSO` and certificate-only groups (with `SCEP` enrollment disabled) are not exposed to the four — but that exception does nothing against `CVE-2026-131524`.

Fixed builds, per `Cisco`'s advisories. Grade per `CVE`:

| `Train` | `CVE-2026-131524` (`September`) | `All five` (`December`) |
| --- | --- | --- |
| `ASA 9.16` and earlier | `9.16.4.103` | migrate |
| `ASA 9.18` | `9.18.4.94` | migrate |
| `ASA 9.19` | no fixed release | migrate |
| `ASA 9.20` | `9.20.4.49` | `9.20.4.54` |
| `ASA 9.22` | `9.22.3.26` | `9.22.3.50` |
| `ASA 9.23` | `9.23.1.47` | migrate |
| `ASA 9.24` | `9.24.1.26` | `9.24.10.3` |
| `FTD 7.0` and earlier | `7.0.10` | migrate |
| `FTD 7.2` | `7.2.12` | migrate |
| `FTD 7.3` | no fixed release | migrate |
| `FTD 7.4` | `7.4.8` | hot fix `7.4.12-HZ-3` (`7.4.13` due `January 2027`) |
| `FTD 7.6` | `7.6.6` | hot fix `7.6.10-ES-1` (`7.6.11` due `January 2027`) |
| `FTD 7.7` | `7.7.13` | migrate |
| `FTD 10.0` | `10.0.2` | migrate |
| `FTD 10.1` | `10.1.0` | hot fix `10.1.1-F-2` (`200 Series`) / `10.1.1-E-1` |

There is no workaround for any of the five. Confirm your exact release in the `Cisco Software Checker` before closing the ticket.

## `Usage`

```bash
# grade a version (per-CVE verdicts, September vs December floors)
python3 cisco_asa_ftd_scanner.py --product asa --version 9.20.4.49   # 131524 PATCHED, siblings VULNERABLE
python3 cisco_asa_ftd_scanner.py --product asa --version 9.20.4.235  # affected hot fix, VULNERABLE
python3 cisco_asa_ftd_scanner.py --product ftd --version 7.4.12-HZ-3

# add the configuration precondition from a running-config capture
python3 cisco_asa_ftd_scanner.py --product asa --version 9.20.4.40 --config running-config.txt

# or parse both out of show version output
python3 cisco_asa_ftd_scanner.py --show-version show-version.txt --config running-config.txt

# a live portal: one plain GET, markers only, version stays UNKNOWN
python3 cisco_asa_ftd_scanner.py --url https://vpn.example.com

# a whole fleet at once, machine output, the fixed-build tables
python3 cisco_asa_ftd_scanner.py --inventory-json fleet.example.json
python3 cisco_asa_ftd_scanner.py --product asa --version 9.20.4.49 --json
python3 cisco_asa_ftd_scanner.py --list
```

`--config` reads `webvpn` / `enable`, `crypto ikev2 enable ... client-services`, `aaa-server ... protocol ldap|radius`, and tunnel-group `authentication-server-group` lines, then folds the precondition into each verdict: a vulnerable version without the feature reads `NOT_EXPOSED`, never `PATCHED`, because enabling the feature later re-opens it. `--url` does one plain `GET` of `/+CSCOE+/logon.html` (falling back to `/`) and reports portal markers; `ASA`/`FTD` portals almost never disclose the version, so remote mode says `UNKNOWN` and points you at `show version` instead of guessing. `--inventory-json` takes `[{"host": "fw-1", "product": "asa", "version": "9.20.4.49", "ssl_vpn": true, "interactive": true}]`. Every mode reports `cve_verdicts` per `CVE` in `--json`.

Exit codes: `0` patched / not exposed / not applicable, `1` vulnerable to any of the five, `2` unknown, `3` usage error.

Portals ship self-signed certificates by default, so `--url` skips `TLS` verification. It never sends credentials over that channel — it never sends any.

## `Traps`

* The `September` trap, the reason this scanner exists. If you took the `September` hardening build, you are covered for the exploited `10.0` and still open to four `SSL VPN` authentication flaws if any tunnel group uses `LDAP`/`RADIUS`/`LOCAL`. `Cisco`'s own guidance is to go straight to the `December` builds. Any tool that gives one patched verdict for a `September` build is lying to you.
* The hot fix number trap. `ASA 9.18.4.135`, `9.20.4.235`, `9.22.3.191`, `9.23.1.195`, `9.23.1.211`, `9.24.1.155` and `9.24.1.221` are listed affected although every one numbers above its train's fixed release — interim builds branch separately, so version numbers do not order the way they look. This scanner names all seven `VULNERABLE`, and grades any other `ASA` build with a fourth component of `100` or more (other than the exact `9.16.4.103` floor) `UNKNOWN` with a pointer to the `Software Checker`, instead of running a `>=` comparison that would call them patched. Note the `December` target `9.20.4.54` itself sits below the affected `9.20.4.235`: install the listed release, not the bigger number.
* The no-fix train trap. `ASA 9.19` and `FTD 7.3` have vulnerable builds and no fixed release in either table. They grade `VULNERABLE` with migrate guidance, never `UNKNOWN`-safe. Same shape for trains with a `September` build but no `December` one (`ASA 9.16`/`9.18`/`9.23`, `FTD 7.0`/`7.2`/`7.7`/`10.0`): patched for the `10.0`, still open to the siblings, migrate.
* The plain-base trap on `FTD`. `7.4.12` without `-HZ-3`, `7.6.10` without `-ES-1`, and plain `10.1.1` without `-E-1`/`-F-2` do not carry the sibling fixes. The suffix is the patch. `7.4.13` and `7.6.11` (due `January 2027`) are graded as carrying them; `10.1.2` is graded the same way and labelled inferred, since no source names it yet.
* The precondition trap, in both directions. A vulnerable version with no `VPN` feature enabled is not exploitable today and grades `NOT_EXPOSED` — but it is one `webvpn enable` away from exposed, so it never grades `PATCHED`. The reverse also bites: `SAML`-only or certificate-only `SSL VPN` escapes the four siblings and is still fully exposed to the exploited `10.0`. And `IKEv2`-only devices are exposed to `CVE-2026-131524` with no `SSL VPN` at all.
* The unlisted train trap. `ASA 9.17`/`9.21`/`9.25+` and `FTD 7.1`/`7.5`/`10.2+` appear in neither `Cisco` table. Absence from the table is not a clean bill; this scanner grades them `UNKNOWN` and sends you to the `Software Checker`.
* The patch-is-not-enough trap. Exploitation was already happening in `November`, before anyone outside `Cisco` knew, and `Cisco` published no `IOC`s or investigation steps — concerned customers are directed to `TAC`. Upgrading closes the hole; it does not remove an intruder who came through it. An exposed, unpatched-until-now device needs review, which is why `CISA` flagged forensic triage.
* The `FMC` trap. `Secure Firewall Management Center` is not affected by `CVE-2026-131524`. Do not burn a maintenance window on the manager; spend it on the `ASA`/`FTD` devices it manages.

## `Sources`

* `Cisco` advisories `cisco-sa-asaftd-vpn-rce-r4rHZ4QV` (`2026-12-16`, `CVE-2026-131524`: `10.0`, `CWE-122`, `CSCwu17860`, exploitation known since `November`, no workaround, `FMC` not affected), `cisco-sa-asaftd-authbypass-h79qD82x` (`2026-12-16`, updated `2026-12-17`: the four siblings, interactive-auth precondition, `December` fixed builds) and `cisco-sa-hardening-asaftdfmc-uvpPROhN` (`2026-09-16`: the `September` first-fixed builds)
* `CISA KEV` — `CVE-2026-131524` added `2026-12-16`, due `2026-12-19`, forensic triage required
* `Rapid7` (`2026-12-16`, updated `2026-12-17` — September vs December table, `ASA 9.19` / `FTD 7.3` no-fix branches, config signals)
* `Censys`, `Picus Security`, `EmergentSec`, `Ostorlab` (corroboration, and the seven affected hot fix builds above the fixed number)
* `SecurityWeek`, `The Hacker News`, `The Register` via secondary coverage (sibling scores `7.4`/`6.8`/`5.3`/`5.3`, `Armadin` / `watchTowr` credit)

Where sources disagree, this scanner follows the vendor advisory and says so. Two live disagreements: the `FTD 10.1` `September` floor (`10.1.0` appears in `SecurityWeek`/`KyberKit` tables and is absent from `Rapid7`'s, which stops at `10.0.2` — graded as a `September` floor here, since the `December` hot fix `10.1.1-E-1`/`-F-2` only makes sense on top of it); and the crossed hot fix numbers, which `Cisco`'s sources do not explain — the affected list wins over numeric ordering either way.

## `Related work`

A public `Sn1per` detection for `CVE-2026-131524` exists: it sends the `Secure Client` init handshake, reads the `<version who="sg">` reply, and grades against the `September` table including the no-fix trains. That is a valid live check for a portal you own; it grades the `10.0` only, so it cannot tell a `September`-patched fleet from a `December`-patched one, and it does not read your config preconditions. No template for this `CVE` existed in `projectdiscovery/nuclei-templates` as of `2026-12-19` (checked live). This scanner is the other half: detection-only, no handshake, per-`CVE` grading across all five plus `show version` / running-config parsing. No public exploit code was reported for any of the five as of `2026-12-17`; this tool is the defensive counterpart and sends no exploit traffic.

## `Thanks to`

* `Cisco PSIRT` — for the advisories and the fixed-build tables
* `Armadin` and `watchTowr` — for finding the four siblings before someone else did
* `Rapid7`, `Censys`, `Picus Security` — for publishing the traps instead of just the headline
* `Sn1per` — for the live detection this scanner deliberately does not imitate

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `ASA` or `FTD` with remote access `VPN`, upgrade to the `December` build for your train today — then review the device, because the exploitation started in `November`.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
