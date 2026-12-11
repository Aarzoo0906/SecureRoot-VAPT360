"""D-06 (2026-12-07): Rocky Linux / AlmaLinux RPM matching against the REAL OSV feeds.

Evidence: the complete official OSV exports (Rocky Linux 5,275 and AlmaLinux 6,958 advisories, fetched 2026-12-07 from
osv-vulnerabilities.storage.googleapis.com). Findings that shaped these tests:
* the advisories name BINARY RPMs (one advisory lists every subpackage); a source name appears only when a binary of
  that name exists, or for a few source-only advisories (RLSA-2026:19216 lists only `python3.9`);
* subpackages built from a source RPM may carry their own version (bpftool 7.x from the kernel SRPM 5.14.0-...), so an
  entry matched through the SOURCE name must be evaluated at the source version-release (false negative before);
* the Rocky feed publishes SIG/Cloud kernel advisories (RXSA-*) in the plain "Rocky Linux:9" ecosystem with
  `.cloud.` releases, which matched the standard kernel (false positive before);
* the Rocky feed truncates epochs of 10 and above to the last digit (bind 32 -> "2:", RLSA-2026:98497; AlmaLinux
  ALSA-2026:98497 states "32:"), a silent false negative before.

The advisory entries below are verbatim excerpts of those real records (ids kept). The component purls are
CONSTRUCTED in Syft's rpm form (`epoch=` and `upstream=<srpm file>` qualifiers) for the versions under test.
Pure functions; no database rows are written.
"""
from app.modules.sbom.vulnerabilities.classification import MatchClass, Reason
from app.modules.sbom.vulnerabilities.matching import ComponentInput, identify_component, match_osv
from app.modules.sbom.vulnerabilities.versions.base import compare
from app.modules.sbom.vulnerabilities.versions import scheme_for_ecosystem
from app.modules.sbom_vulnerabilities.evaluation import osv_record

ROCKY9 = "Rocky Linux:9"
ALMA9 = "AlmaLinux:9"


def _record(rid, entries):
    return osv_record(rid, ["CVE-2099-0601"], False, [
        {"ecosystem": eco, "package_name_original": name, "ranges": [{"type": "ECOSYSTEM", "events": events}],
         "versions": [], "versions_truncated": False} for eco, name, events in entries])


def _fixed(eco, name, fixed):
    return (eco, name, [{"introduced": "0"}, {"fixed": fixed}])


def _match(purl, record):
    ident = identify_component(ComponentInput("b" * 64, purl=purl, cpe=None, version=None))
    return ident, match_osv(ident, record)


# real RLSA-2026:90365 kernel entry and RXSA-2026:90365 SIG/Cloud entry (same ecosystem in the Rocky feed)
RLSA_KERNEL = _record("RLSA-2026:90365", [_fixed(ROCKY9, "kernel", "0:5.14.0-687.61.1.el9_8")])
RXSA_KERNEL = _record("RXSA-2026:90365", [_fixed(ROCKY9, "kernel", "0:5.14.0-687.61.1.el9_8.cloud.1.0")])
# real RLSA-2026:98497 (Rocky, truncated epoch) and ALSA-2026:98497 (Alma) bind-libs entries
RLSA_BIND = _record("RLSA-2026:98497", [_fixed(ROCKY9, "bind-libs", "2:9.16.50-12.el9_9.1")])
ALSA_BIND = _record("ALSA-2026:98497", [_fixed(ALMA9, "bind-libs", "32:9.16.50-12.el9_9.1")])
# real RLSA-2026:98484 openssl entries (source and binary subpackage both listed)
RLSA_OPENSSL = _record("RLSA-2026:98484", [_fixed(ROCKY9, "openssl", "1:3.5.9-1.el9_9"),
                                           _fixed(ROCKY9, "openssl-libs", "1:3.5.9-1.el9_9")])
# real RLSA-2026:19216: lists only the source name python3.9
RLSA_PY39 = _record("RLSA-2026:19216", [_fixed(ROCKY9, "python3.9", "0:3.9.25-7.el9_8")])

BPFTOOL = "pkg:rpm/rocky/bpftool@7.4.0-503.21.1.el9_5?arch=x86_64&distro=rocky-9.5&upstream=kernel-5.14.0-503.21.1.el9_5.src.rpm"
KERNEL_CORE_FIXED = ("pkg:rpm/rocky/kernel-core@5.14.0-687.61.1.el9_8?arch=x86_64&distro=rocky-9.5"
                     "&upstream=kernel-5.14.0-687.61.1.el9_8.src.rpm")
BIND_LIBS = ("pkg:rpm/rocky/bind-libs@9.16.23-24.el9_5?arch=x86_64&distro=rocky-9.5&epoch=32"
             "&upstream=bind-9.16.23-24.el9_5.src.rpm")


# ---------------------------------------------------------------- source-name entries use the source version

def test_a_subpackage_with_its_own_version_is_evaluated_at_the_source_rpm_version():
    # The defect: bpftool 7.4.0 sorts above every kernel 5.14.0 fix, so a kernel advisory never applied to it.
    assert compare(scheme_for_ecosystem(ROCKY9), "7.4.0-503.21.1.el9_5", "0:5.14.0-687.61.1.el9_8") == 1
    ident, m = _match(BPFTOOL, RLSA_KERNEL)
    assert m is not None and m.match_class is MatchClass.CONFIRMED
    assert m.evidence["evaluated_version"] == "5.14.0-503.21.1.el9_5"                 # the source version-release
    assert ident.version == "7.4.0-503.21.1.el9_5"                                    # binary identity unchanged
    assert m.evidence["matched_identity"] == {"ecosystem": ROCKY9, "name": "bpftool"}
    assert any("source package kernel 5.14.0-503.21.1.el9_5" in n and "bpftool 7.4.0" in n for n in m.evidence["notes"])


def test_a_subpackage_at_the_fixed_source_build_is_not_affected():
    purl = BPFTOOL.replace("503.21.1.el9_5.src", "687.61.1.el9_8.src").replace("7.4.0-503.21.1.el9_5", "7.4.0-687.61.1.el9_8")
    _, m = _match(purl, RLSA_KERNEL)
    assert m is not None and m.match_class is MatchClass.NO_MATCH


def test_an_entry_naming_the_binary_still_uses_the_binary_version():
    record = _record("RLSA-2099:0001", [_fixed(ROCKY9, "bpftool", "0:7.5.0-1.el9")])
    _, m = _match(BPFTOOL, record)
    assert m is not None and m.match_class is MatchClass.CONFIRMED
    assert m.evidence["evaluated_version"] == "7.4.0-503.21.1.el9_5" and not m.evidence["notes"]


def test_the_binary_epoch_is_applied_to_the_source_version():
    purl = "pkg:rpm/rocky/openssl-libs@3.2.2-6.el9_5?arch=x86_64&distro=rocky-9.5&epoch=1&upstream=openssl-3.2.2-6.el9_5.src.rpm"
    ident, m = _match(purl, RLSA_OPENSSL)
    assert ident.source_version == "1:3.2.2-6.el9_5" == ident.version
    assert m is not None and m.match_class is MatchClass.CONFIRMED and not m.evidence["notes"]
    above = purl.replace("3.2.2-6.el9_5", "3.5.9-1.el9_9")
    assert _match(above, RLSA_OPENSSL)[1].match_class is MatchClass.NO_MATCH


def test_a_source_only_advisory_matches_through_the_upstream_qualifier():
    purl = "pkg:rpm/rocky/python3-libs@3.9.21-2.el9?arch=x86_64&distro=rocky-9.5&upstream=python3.9-3.9.21-2.el9.src.rpm"
    _, m = _match(purl, RLSA_PY39)
    assert m is not None and m.match_class is MatchClass.CONFIRMED


def test_without_an_upstream_qualifier_the_source_is_not_assumed():
    _, m = _match("pkg:rpm/rocky/python3-libs@3.9.21-2.el9?arch=x86_64&distro=rocky-9.5", RLSA_PY39)
    assert m is None                                     # documented limitation: no source information, no match


def test_malformed_source_rpm_metadata_is_reported_and_never_guessed():
    purl = "pkg:rpm/rocky/bpftool@7.4.0-503.21.1.el9_5?arch=x86_64&distro=rocky-9.5&upstream=kernel.src.rpm"
    ident, m = _match(purl, RLSA_KERNEL)
    assert Reason.SOURCE_METADATA_INVALID in ident.reasons and ident.source_version is None
    assert m is None                                     # the source name is not usable, so the kernel entry is not applied
    own = _record("RLSA-2099:0002", [_fixed(ROCKY9, "bpftool", "0:7.5.0-1.el9")])
    assert _match(purl, own)[1].match_class is MatchClass.CONFIRMED                 # binary-named entries still work


# ---------------------------------------------------------------- SIG/Cloud variant entries

def test_a_sig_cloud_advisory_does_not_apply_to_the_standard_kernel():
    assert _match(KERNEL_CORE_FIXED, RXSA_KERNEL)[1] is None                     # before: CONFIRMED (false positive)
    assert _match(KERNEL_CORE_FIXED, RLSA_KERNEL)[1].match_class is MatchClass.NO_MATCH


def test_a_sig_cloud_advisory_still_applies_to_a_cloud_build():
    purl = ("pkg:rpm/rocky/kernel-core@5.14.0-687.21.1.el9_8.cloud.1.0?arch=x86_64&distro=rocky-9.5"
            "&upstream=kernel-5.14.0-687.21.1.el9_8.cloud.1.0.src.rpm")
    _, m = _match(purl, RXSA_KERNEL)
    assert m is not None and m.match_class is MatchClass.CONFIRMED


def test_an_advisory_mixing_variant_and_standard_entries_keeps_the_standard_one():
    mixed = _record("RLSA-2099:0003", [_fixed(ROCKY9, "kernel", "0:5.14.0-687.61.1.el9_8.cloud.1.0"),
                                       _fixed(ROCKY9, "kernel", "0:5.14.0-690.1.1.el9_8")])
    _, m = _match(KERNEL_CORE_FIXED, mixed)
    assert m is not None and m.match_class is MatchClass.CONFIRMED and m.evidence["fixed_in"] == "0:5.14.0-690.1.1.el9_8"


# ---------------------------------------------------------------- Rocky epoch truncation

def test_a_truncated_rocky_epoch_is_reported_as_probable_not_silently_missed():
    assert compare(scheme_for_ecosystem(ROCKY9), "32:9.16.23-24.el9_5", "2:9.16.50-12.el9_9.1") == 1   # the old miss
    _, m = _match(BIND_LIBS, RLSA_BIND)
    assert m is not None and m.match_class is MatchClass.PROBABLE                 # never CONFIRMED on a repaired bound
    assert Reason.SOURCE_EPOCH_UNRELIABLE.value in m.evidence["reasons"]
    assert m.evidence["fixed_in"] == "32:9.16.50-12.el9_9.1"
    assert any("truncates epochs" in n and "epoch 32" in n for n in m.evidence["notes"])


def test_a_component_at_the_fix_is_not_affected_after_the_epoch_repair():
    _, m = _match(BIND_LIBS.replace("9.16.23-24.el9_5", "9.16.50-12.el9_9.1"), RLSA_BIND)
    assert m is not None and m.match_class is MatchClass.NO_MATCH


def test_the_alma_feed_states_the_epoch_and_is_confirmed_without_repair():
    purl = BIND_LIBS.replace("pkg:rpm/rocky/", "pkg:rpm/almalinux/").replace("distro=rocky-9.5", "distro=almalinux-9.5")
    _, m = _match(purl, ALSA_BIND)
    assert m is not None and m.match_class is MatchClass.CONFIRMED and not m.evidence["notes"]


def test_epochs_below_ten_and_other_digits_are_never_rewritten():
    two = BIND_LIBS.replace("epoch=32", "epoch=2")                                # a genuine epoch 2
    _, m = _match(two, RLSA_BIND)
    assert m.match_class is MatchClass.CONFIRMED and Reason.SOURCE_EPOCH_UNRELIABLE.value not in m.evidence["reasons"]
    other = BIND_LIBS.replace("epoch=32", "epoch=33")                             # 33 % 10 = 3, stated 2: not repaired
    _, m = _match(other, RLSA_BIND)
    assert m.match_class is MatchClass.NO_MATCH and not m.evidence["notes"]
