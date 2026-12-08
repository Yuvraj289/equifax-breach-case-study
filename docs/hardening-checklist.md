# Hardening and implementation checklist

## Patch management
- [ ] Automated inventory of all internet-facing apps and framework versions
- [ ] Critical/actively exploited flaws patched within 48-72 hours
- [ ] Authenticated re-scan after every patch to verify it
- [ ] Software composition analysis (SCA) in the build pipeline

## Configuration
- [ ] Web application firewall in front of public apps, with virtual-patch rules
- [ ] Unused components removed, detailed error pages disabled
- [ ] Application runs as a low-privilege user
- [ ] CIS Benchmarks applied to servers

## Access control and segmentation
- [ ] Separate web, application and database zones; web tier cannot reach databases directly
- [ ] Credentials in a secrets vault, rotated regularly
- [ ] File shares scanned for plaintext secrets
- [ ] MFA on all admin and remote access
- [ ] Outbound traffic from servers blocked by default

## Monitoring
- [ ] Web, database, firewall and auth logs sent to a SIEM
- [ ] Alerts: expression syntax in headers, web server spawning shells, bulk database queries, large outbound transfers
- [ ] Certificate expiry tracked for every inspection device (30-day warning)
- [ ] Alert when any security tool stops reporting

## Data protection
- [ ] Sensitive fields encrypted or tokenised
- [ ] Retention limits and deletion of old data
- [ ] Access to the most sensitive tables logged

## Incident response
- [ ] Written plan with roles, contacts and notification templates
- [ ] Tabletop exercise at least twice a year
- [ ] Criteria for taking a system offline agreed in advance
