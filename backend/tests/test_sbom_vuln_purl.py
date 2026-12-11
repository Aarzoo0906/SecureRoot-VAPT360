"""Package URL parsing and package identity (checkpoint 2A.2). Database-free: run with --noconftest."""
from __future__ import annotations

import pytest

from app.modules.sbom.vulnerabilities.purl import IdentityError, PurlError, normalise_name, package_identity, parse_purl


def test_full_purl_is_split_into_its_components_and_keeps_the_original():
    text = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar&Classifier=sources#src/main"
    p = parse_purl(text)
    assert (p.type, p.namespace, p.name, p.version) == ("maven", ("org.apache.logging.log4j",), "log4j-core", "2.14.1")
    assert p.qualifiers == (("classifier", "sources"), ("type", "jar"))          # keys lower-cased, sorted
    assert p.subpath == "src/main"
    assert p.original == text
    assert p.qualifier("type") == "jar"


def test_scheme_and_type_are_case_insensitive_and_extra_slashes_are_tolerated():
    p = parse_purl("PKG:///NPM/left-pad@1.3.0")
    assert (p.type, p.name, p.version) == ("npm", "left-pad", "1.3.0")


def test_percent_encoding_is_decoded_strictly():
    p = parse_purl("pkg:npm/%40angular/core@16.0.0%2Bbuild")
    assert p.namespace == ("@angular",) and p.version == "16.0.0+build"
    p = parse_purl("pkg:generic/caf%C3%A9@1.0")
    assert p.name == "café"


def test_unencoded_npm_scope_is_accepted_and_versionless_purls_have_no_version():
    p = parse_purl("pkg:npm/@angular/core@16.0.0")
    assert p.namespace == ("@angular",) and p.version == "16.0.0"
    p = parse_purl("pkg:npm/@angular/core")
    assert p.namespace == ("@angular",) and p.name == "core" and p.version is None


def test_hash_and_question_mark_are_split_from_the_right():
    p = parse_purl("pkg:golang/example.com/mod@v1.0.0?goos=linux#pkg/sub")
    assert p.qualifiers == (("goos", "linux"),) and p.subpath == "pkg/sub" and p.version == "v1.0.0"
    p = parse_purl("pkg:generic/x@1.0#a/../b/./c")
    assert p.subpath == "a/b/c"                                                   # ".." and "." segments dropped


def test_empty_qualifier_values_are_dropped():
    assert parse_purl("pkg:npm/a@1.0.0?arch=&os=linux").qualifiers == (("os", "linux"),)


@pytest.mark.parametrize("bad", [
    "", "   ", "npm/left-pad@1.0", "pkg:", "pkg:npm", "pkg:npm/", "pkg:/left-pad", "http://npm/left-pad",
    "pkg:1npm/left-pad", "pkg:np m/left-pad", "pkg:npm/left pad", "pkg:npm/%zzleft", "pkg:npm/%ff%fe",
    "pkg:npm/a%00b", "pkg:npm/a@1.0?x=1&x=2", "pkg:npm/a@1.0?=1", "pkg:npm/a@1.0?k", "pkg:" + "a" * 2001, None, 42,
])
def test_invalid_purls_are_rejected(bad):
    with pytest.raises(PurlError):
        parse_purl(bad)


# ---------------------------------------------------------------- identity per ecosystem

def test_npm_identity_keeps_the_scope_and_case():
    assert package_identity(parse_purl("pkg:npm/%40Scope/Pkg@1.0.0")).name == "@Scope/Pkg"
    ident = package_identity(parse_purl("pkg:npm/lodash@4.17.21"))
    assert (ident.ecosystem, ident.name, ident.comparable) == ("npm", "lodash", True)


def test_npm_namespace_must_be_a_scope():
    with pytest.raises(IdentityError) as exc:
        package_identity(parse_purl("pkg:npm/scope/name@1.0.0"))
    assert exc.value.code == "invalid_purl"
    with pytest.raises(IdentityError):
        package_identity(parse_purl("pkg:npm/@a/@b/name@1.0.0"))


def test_pypi_identity_uses_pep503_normalisation_and_keeps_the_original():
    ident = package_identity(parse_purl("pkg:pypi/Django_REST.framework@3.14.0"))
    assert (ident.ecosystem, ident.name, ident.original_name) == ("PyPI", "django-rest-framework", "Django_REST.framework")
    assert normalise_name("PyPI", "zope..interface") == "zope-interface"
    assert normalise_name("npm", "Zope_Interface") == "Zope_Interface"                 # other ecosystems untouched
    with pytest.raises(IdentityError):
        package_identity(parse_purl("pkg:pypi/ns/name@1.0"))


def test_maven_identity_is_group_and_artifact():
    ident = package_identity(parse_purl("pkg:maven/org.springframework/spring-core@5.3.18"))
    assert (ident.ecosystem, ident.name) == ("Maven", "org.springframework:spring-core")
    for bad in ("pkg:maven/spring-core@5.3.18", "pkg:maven/org/springframework/spring-core@5.3.18"):
        with pytest.raises(IdentityError):
            package_identity(parse_purl(bad))


def test_go_identity_is_the_full_module_path():
    ident = package_identity(parse_purl("pkg:golang/github.com/gorilla/mux@v1.8.0"))
    assert (ident.ecosystem, ident.name) == ("Go", "github.com/gorilla/mux")
    with pytest.raises(IdentityError):
        package_identity(parse_purl("pkg:golang/mux@v1.8.0"))


def test_list_only_ecosystems_are_not_comparable():
    ident = package_identity(parse_purl("pkg:hex/phoenix@1.7.0"))
    assert (ident.ecosystem, ident.name, ident.comparable) == ("Hex", "phoenix", False)
    assert package_identity(parse_purl("pkg:pub/http@1.1.0")).comparable is False


@pytest.mark.parametrize("purl, ecosystem, name", [
    ("pkg:cargo/serde@1.0.0", "crates.io", "serde"), ("pkg:gem/rails@7.0.4", "RubyGems", "rails"),
    ("pkg:nuget/Newtonsoft.Json@13.0.1", "NuGet", "Newtonsoft.Json"),
    ("pkg:composer/laravel/framework@10.0.0", "Packagist", "laravel/framework")])
def test_workstream_g_ecosystems_are_comparable_with_unchanged_names(purl, ecosystem, name):
    """Phase 2 completion (G): comparators exist; the identity (and its case) is exactly what it was before."""
    ident = package_identity(parse_purl(purl))
    assert (ident.ecosystem, ident.name, ident.comparable) == (ecosystem, name, True)


@pytest.mark.parametrize("purl,code", [
    # Phase 3: deb/rpm/apk are identified only for a supported distribution with a release (test_container_distro_matching)
    ("pkg:rpm/fedora/curl@7.50.3-1.fc25", "unsupported_distribution"),
    ("pkg:deb/debian/openssl@3.0.11-1~deb12u2", "distribution_release_unknown"),
    ("pkg:apk/alpine/musl@1.2.4-r2", "distribution_release_unknown"),
    ("pkg:generic/openssl@3.0.0", "unsupported_ecosystem"), ("pkg:github/package-url/purl-spec@244fd47e", "unsupported_ecosystem")])
def test_distribution_and_unknown_types_are_unsupported(purl, code):
    with pytest.raises(IdentityError) as exc:
        package_identity(parse_purl(purl))
    assert exc.value.code == code
