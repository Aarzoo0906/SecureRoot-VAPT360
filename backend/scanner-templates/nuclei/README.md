# Vendored Nuclei templates

Source: https://github.com/projectdiscovery/nuclei-templates, release **v10.5.1**
(MIT licence, see `LICENSE.nuclei-templates.md`). Files are byte-identical to
upstream and listed with their SHA-256 in `MANIFEST.sha256`.

Only these seven templates are shipped in the worker image, read-only. The
three `http/*` files form the selectable `baseline-headers` set
(`TEMPLATE_ALLOWLIST` in `backend/app/scanners/api/nuclei.py`). The four
`ssl/*` files are vetted but disabled (`DISABLED_TEMPLATE_SETS`): Nuclei's
`ssl` protocol does not use the HTTP egress proxy, so they cannot reach a
target from the worker. Each was read in full before inclusion:

| File | Requests it sends | Notes |
| --- | --- | --- |
| `http/misconfiguration/http-missing-security-headers.yaml` | 1 GET | same-host redirects only (max 3); header matchers |
| `http/technologies/tech-detect.yaml` | 1 GET | same-host redirects (max 2); regex matchers only |
| `http/miscellaneous/options-method.yaml` | 1 OPTIONS | header extractor |
| `ssl/tls-version.yaml` | 4 TLS handshakes | no HTTP |
| `ssl/expired-ssl.yaml` | 1 TLS handshake | no HTTP |
| `ssl/self-signed-ssl.yaml` | 1 TLS handshake | no HTTP |
| `ssl/weak-cipher-suites.yaml` | 4 TLS handshakes | no HTTP |

None fuzzes, authenticates, sends a body, uses out-of-band callbacks or
changes state. To add a template: review its YAML, copy it byte-exact from a
pinned upstream tag, add it to `MANIFEST.sha256` and to the allowlist, and
extend the tests. Do not edit a vendored file.
