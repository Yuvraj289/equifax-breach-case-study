# Equifax Breach Case Study and Defensive Toolkit

A network security case study of the 2017 Equifax data breach, with small defensive tools that
address the control failures found in the analysis. Built as part of a Network Security
Specialist internship (Task 3: Real-World Case Study Analysis).

## Why this incident
Attackers exploited an unpatched Apache Struts flaw (CVE-2017-5638) in Equifax's public dispute
portal, moved through a flat network, found plaintext credentials and took data on about
147 million people over roughly 76 days. It went undetected partly because a traffic inspection
device had an expired certificate for about 19 months. The failures were basic and preventable.

## What is in this repo
| Path | Purpose |
|---|---|
| `docs/attack-chain-mapping.md` | Attack stages mapped to MITRE ATT&CK and to the control that should have stopped them |
| `docs/hardening-checklist.md` | Preventive measures: patching, configuration, access control, monitoring, data, incident response |
| `docs/lab-guide.md` | Step-by-step lab to test the WAF rule and tools yourself |
| `detection/modsecurity_struts_rule.conf` | WAF rule that blocks expression syntax in the Content-Type header (virtual patch) |
| `detection/struts_ognl_detector.py` | Scans JSON-lines web logs for Struts OGNL-injection attempts |
| `monitoring/cert_expiry_checker.py` | Checks TLS certificate expiry and warns before security tools go blind |
| `sample_data/access_log.jsonl` | Small synthetic log for testing (documentation-range IPs, no real data) |
| `tests/test_tools.py` | Unit tests |

## Quick start
Python 3.8+ and no external packages.

```bash
python3 detection/struts_ognl_detector.py sample_data/access_log.jsonl
python3 monitoring/cert_expiry_checker.py example.com --warn 30 --crit 7
python3 -m unittest discover -s tests -v
```

Example detector output on the sample log: 8 requests scanned, 1 unparseable line skipped, and
3 suspicious requests from 192.0.2.66 and 192.0.2.99.

## Lessons the tools address
1. **Patch missed on a public system** -> WAF virtual patch while the real fix is rolled out.
2. **Attack not seen in logs** -> detector for injection attempts in request headers.
3. **Inspection tool silently blind** -> certificate expiry checker with exit codes for cron/alerting.
4. **Flat network, plaintext secrets, excess data** -> covered in the hardening checklist.

## Results from my own lab
_Add this section after running `docs/lab-guide.md`: your screenshots, what worked, what you
had to change._

## Limitations
- The detector is signature-based and will miss obfuscated payloads; it is a learning tool, not
  a replacement for a WAF or SIEM.
- The sample log is synthetic.
- Facts about the incident come from public reports; see References.

## References
- US House Committee on Oversight and Government Reform, *The Equifax Data Breach* staff report, Dec 2018
- US GAO, *Data Protection: Actions Taken by Equifax and Federal Agencies in Response to the 2017 Breach*, GAO-18-559, Aug 2018
- NIST National Vulnerability Database, CVE-2017-5638
- MITRE ATT&CK, attack.mitre.org
- OWASP ModSecurity Core Rule Set, coreruleset.org
