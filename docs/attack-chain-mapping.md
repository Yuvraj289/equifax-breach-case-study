# Attack chain and control mapping

| Stage | What happened (public reports) | ATT&CK technique | Control that should have stopped or detected it | Covered in this repo |
|---|---|---|---|---|
| Initial access | Exploit of Struts flaw CVE-2017-5638 on the ACIS dispute portal | T1190 Exploit Public-Facing Application | Timely patching, WAF virtual patch | `detection/modsecurity_struts_rule.conf` |
| Execution | Commands run on the web server | T1059 Command and Scripting Interpreter | Least-privilege service account, EDR | docs only |
| Persistence | Web shells reported | T1505.003 Web Shell | File-integrity monitoring | docs only |
| Credential access | Plaintext credentials on a file share | T1552.001 Credentials in Files | Secrets vault, share scanning | `docs/hardening-checklist.md` |
| Lateral movement | Web tier reached many databases | T1021 Remote Services | Network segmentation | `docs/hardening-checklist.md` |
| Collection | About 9,000 queries on about 48 databases | T1005 Data from Local System | Query-volume alerts, data minimisation | docs only |
| Exfiltration | Small chunks over encrypted channels | T1041 Exfiltration Over C2 Channel | Working TLS inspection, egress control | `monitoring/cert_expiry_checker.py` |

Sources: US House Oversight Committee staff report (Dec 2018), GAO-18-559 (Aug 2018), NVD entry for CVE-2017-5638.
