"""Phase 2 completion, hardening 12.3: advisory reference links (pure). The server never fetches a reference; this
only decides whether the UI may render it as a link."""
from __future__ import annotations

import pytest

from app.modules.sbom_vulnerabilities.references import is_trusted


@pytest.mark.parametrize("url", ["https://nvd.nist.gov/vuln/detail/CVE-2021-23337", "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
                                 "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm", "https://gist.github.com/x",
                                 "https://GITHUB.COM/a", "https://nvd.nist.gov:443/x", "https://www.cisa.gov/known-exploited"])
def test_allow_listed_https_hosts_are_trusted(url):
    assert is_trusted(url)


@pytest.mark.parametrize("url", [
    "http://nvd.nist.gov/x",                        # not https
    "https://user:pw@github.com/x",                 # credentials
    "https://github.com:8443/x",                    # non-default port
    "https://127.0.0.1/x", "https://[::1]/x", "https://169.254.169.254/latest/meta-data",   # IP literals
    "https://github.com.evil.example/x", "https://evilgithub.com/x", "https://example.com/advisory",
    "javascript:alert(1)", "data:text/html,x", "ftp://github.com/x", "//github.com/x", "", None,
    "https://github.com/" + "a" * 3000, "https://github.com/a b", "https://nvd.nist.gov:notaport/x",
])
def test_everything_else_is_plain_text(url):
    assert not is_trusted(url)
