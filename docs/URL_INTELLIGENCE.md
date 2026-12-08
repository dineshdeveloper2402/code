UNKNOWN-X – URL Intelligence

Platform: UNKNOWN-X
Category: Network & Threat Intelligence
Module Group: URL Intelligence
Status: Implemented and tested
Version: 22.6

---

1. Overview

UNKNOWN-X URL Intelligence is a defensive URL analysis component designed to examine URL characteristics, retrieve external threat-intelligence information, and analyze HTTP redirect chains.

The module group contains:

1. Static URL Analysis
2. URLhaus Threat Intelligence
3. URLhaus Response Enrichment
4. URL Redirect & Chain Intelligence

The platform generates JSON reports and SHA-256 checksum sidecar files.

2. Module Structure

Module| Purpose
"core/url_reputation.py"| Static URL analysis and URLhaus lookup
"core/url_redirect_intelligence.py"| HTTP/HTTPS redirect-chain analysis
"main.py"| Dashboard integration

3. Static URL Analysis

The static analyzer examines URL characteristics without intentionally visiting the destination.

Analysis includes:

- URL scheme
- Hostname
- Port
- Path
- Query parameters
- Fragment
- IP address detection
- URL shortener indicators
- Suspicious keyword indicators
- Punycode indicators
- Unusual hostname characteristics
- Executable file extensions
- Percent-encoded path indicators
- URL length

The resulting risk score is heuristic. It is not a probability of maliciousness.

4. URLhaus Threat Intelligence

The URLhaus integration queries the URLhaus API.

API endpoint:

"https://urlhaus-api.abuse.ch/v1/url/"

Authentication is read from the "URLHAUS_AUTH_KEY" environment variable.

The API key must not be hardcoded into source files or committed to version control.

Possible query outcomes include:

- URL found in URLhaus
- URL not found
- API request failure
- Invalid or unexpected response

A URL not found in URLhaus is not necessarily safe.

5. URLhaus Response Enrichment

The enrichment component normalizes available API response information.

Supported information categories include:

- Database information
- URL information
- Threat information
- Timeline information
- Abuse information
- Blacklist information
- Payload information

Unavailable fields must not be interpreted as proof that no threat exists.

6. URL Redirect & Chain Intelligence

Module:

"core/url_redirect_intelligence.py"

Version:

"22.6.4.1"

The module analyzes HTTP and HTTPS redirect chains.

Features

- HTTP/HTTPS URL validation
- URL credential rejection
- Port validation
- IPv4 and IPv6 destination checks
- DNS resolution
- Blocking non-public destinations
- Resolved-IP connection pinning
- TLS certificate verification
- Relative redirect resolution
- Redirect-chain recording
- Redirect-loop detection
- Maximum redirect limit
- Final URL identification
- JSON report generation
- SHA-256 checksum generation

Redirect Status Handling

The module can report outcomes such as:

- "COMPLETED"
- "REQUEST_FAILED"
- "REDIRECT_LOOP_DETECTED"
- "REDIRECT_WITHOUT_LOCATION"
- "BLOCKED_REDIRECT"
- "MAX_REDIRECT_LIMIT_REACHED"

Request Behavior

The module sends an HTTP GET request with a Range header:

"Range: bytes=0-0"

It does not intentionally read or store response bodies.

A destination server may ignore the Range header. The server receives the request, and the request itself may have server-side effects.

Only analyze URLs you are authorized to access.

7. Security Controls

The redirect analyzer implements the following defensive controls:

1. Rejects unsupported URL schemes.
2. Rejects URLs containing embedded credentials.
3. Rejects invalid ports.
4. Rejects localhost and non-public IP destinations.
5. Rejects DNS responses containing non-public destinations.
6. Pins connections to a validated resolved IP address.
7. Preserves TLS hostname verification.
8. Limits redirect traversal.
9. Detects redirect loops.

These controls reduce exposure to private-network access and DNS-rebinding risks.

They do not constitute a guarantee against every possible network attack or implementation vulnerability.

8. Dashboard Integration

Run the platform:

python main.py

Navigate to:

"[ NETWORK & THREAT INTELLIGENCE ]"

Select:

"23. URL Redirect & Chain Intelligence"

Enter an authorized HTTP or HTTPS URL when prompted.

9. Report Storage

Generated reports are stored in:

"reports/"

Example:

"reports/100680ad546ce6a5_redirect_report.json"

Checksum sidecar:

"reports/100680ad546ce6a5_redirect_report.json.sha256"

The report includes:

- Platform name
- Module name
- Module version
- Generation timestamp
- Redirect analysis results
- Redirect history
- Final URL
- Analysis limitations

The checksum sidecar supports later consistency verification.

A local SHA-256 sidecar is not an authenticated signature. An attacker able to modify both files could replace both values.

10. Testing and Validation

Redirect tests

python -m unittest tests.test_url_redirect -v

Tests cover:

- Normal redirect
- Multiple redirects
- Relative redirects
- Redirect loops
- Maximum redirect limit

Security tests

python -m unittest tests.test_url_redirect_security -v

Tests cover:

- IPv4 localhost
- Private IPv4
- Public IPv4
- IPv6 loopback
- IPv6 private addresses
- IPv6 link-local addresses
- Public IPv6
- Private DNS destinations
- Mixed public/private DNS responses
- DNS resolution failure
- Invalid URL schemes
- Invalid ports
- URL credentials
- Missing hostname
- Localhost redirect blocking

Combined regression test

python -m unittest tests.test_url_redirect tests.test_url_redirect_security -v

Recorded result:

- Tests passed: 20
- Failures: 0
- Errors: 0

These tests use mocked responses and DNS behavior. They do not establish security under every live network condition.

Live integration test

An authorized request to:

"https://example.com"

produced:

- URL validation: PASS
- HTTP response: 206
- Redirect count: 0
- Loop detected: False
- Report generation: PASS
- Checksum generation: PASS

Report validation

python -m json.tool reports/100680ad546ce6a5_redirect_report.json > /dev/null

Recorded result:

"JSON VALID"

The report SHA-256 matched its checksum sidecar.

11. Limitations

- URL reputation results depend on external threat-intelligence availability.
- Threat-intelligence databases may not contain every malicious URL.
- Static indicators can produce false positives and false negatives.
- Redirect analysis does not establish whether a website is malicious.
- Public IP classification does not guarantee that a destination is trustworthy.
- HTTP requests can cause server-side effects.
- A Range request does not guarantee that the server will return only one byte.
- Local reports and checksum files are not independently authenticated.
- Mock-based tests do not replace comprehensive live-network security testing.

12. Legal and Ethical Use

UNKNOWN-X URL Intelligence is intended for authorized defensive security research, threat intelligence, and forensic analysis.

Use it only against URLs you are permitted to analyze.

Do not use the platform to access private systems, bypass authorization, or conduct unauthorized security testing.

---

UNKNOWN-X – Network & Threat Intelligence

Documentation Version: 1.0
Module Version: 22.6.4.1
