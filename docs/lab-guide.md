# Lab guide: test the WAF rule yourself

Do this only on your own machine or lab VM. The test request below is harmless: it only contains
a string that the rule looks for, and it does not exploit anything.

## 1. Start a WAF in front of a test backend
Requires Docker. Check the image documentation at https://hub.docker.com/r/owasp/modsecurity-crs
for the current environment variable names, then run something like:

```bash
# a simple backend
docker run -d --name backend -p 9000:80 nginx

# ModSecurity + OWASP CRS reverse proxy in front of it
docker run -d --name waf -p 8080:8080 \
  -e PROXY=1 -e BACKEND=http://host.docker.internal:9000 \
  owasp/modsecurity-crs:nginx
```

## 2. Add the custom rule
Copy `detection/modsecurity_struts_rule.conf` into the container's custom rules location
(see the image docs), then restart the container.

## 3. Send a normal request and a test request
```bash
curl -i http://localhost:8080/                                   # expect 200
curl -i -H 'Content-Type: %{#_memberAccess}' http://localhost:8080/   # expect 403
```

## 4. Record your results
Take screenshots of both responses and the WAF log line, and save them under `docs/screenshots/`.
Add a short "Results" section to the README with what you observed and any problems you hit.

## 5. Run the log detector on your own logs
Configure your web server to log `Content-Type` as JSON lines (fields: `ts`, `src_ip`, `method`,
`path`, `content_type`, `status`), then:
```bash
python3 detection/struts_ognl_detector.py your_access_log.jsonl
```

## 6. Check certificate expiry
```bash
python3 monitoring/cert_expiry_checker.py example.com your-test-host:8443
```
