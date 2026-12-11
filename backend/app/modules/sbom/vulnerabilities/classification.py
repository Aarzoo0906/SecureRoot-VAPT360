"""Match classes and the fixed reason codes (checkpoint 2A.2).

CONFIRMED
    OSV only. The component's ecosystem is supported, its normalised package
    identity equals the record's, the version parses with that ecosystem's
    comparator, and it falls inside a declared range or is listed explicitly.
PROBABLE
    The identity is established but applicability cannot be fully evaluated:
    every CPE-based (NVD) result, GIT or unsupported range types, unparseable
    range bounds, NVD configurations with further conditions, versions that
    cannot be ordered, or an explicit-list hit in an ecosystem without a
    comparator. Needs human review. Never promoted automatically.
INSUFFICIENT_INFORMATION
    Not enough reliable data: no or invalid identifier, unsupported
    ecosystem, missing/wildcard/unparseable version, a purl version that
    conflicts with the component version, a truncated version list, or a
    record without applicability data.
NO_MATCH
    Identity and version were evaluated reliably and the version is outside
    every range the record declares.

No numeric confidence is computed. Every result carries reason codes from
`Reason`, a closed list.
"""
from __future__ import annotations

import enum


class MatchClass(str, enum.Enum):
    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    INSUFFICIENT_INFORMATION = "insufficient_information"
    NO_MATCH = "no_match"


class Reason(str, enum.Enum):
    # component identification
    NO_PACKAGE_IDENTIFIER = "no_package_identifier"
    INVALID_PURL = "invalid_purl"
    INVALID_CPE = "invalid_cpe"
    UNSUPPORTED_ECOSYSTEM = "unsupported_ecosystem"
    UNSUPPORTED_DISTRIBUTION = "unsupported_distribution"         # Phase 3: deb/rpm/apk of an unsupported distro
    DISTRIBUTION_RELEASE_UNKNOWN = "distribution_release_unknown" # Phase 3: no usable distro=<name>-<release>
    CPE_IDENTITY_UNSPECIFIED = "cpe_identity_unspecified"
    MISSING_VERSION = "missing_version"
    WILDCARD_VERSION = "wildcard_version"
    VERSION_CONFLICT = "version_conflict"                       # purl version vs component version
    UNPARSEABLE_VERSION = "unparseable_version"
    SOURCE_METADATA_INVALID = "source_metadata_invalid"           # deb/rpm `upstream` qualifier unusable
    SOURCE_EPOCH_UNRELIABLE = "source_epoch_unreliable"           # D-06: Rocky feed truncates epochs >= 10
    # OSV evaluation
    VERSION_IN_RANGE = "version_in_range"
    VERSION_IN_EXPLICIT_LIST = "version_in_explicit_list"
    VERSION_OUTSIDE_RANGES = "version_outside_ranges"
    LIST_ONLY_ECOSYSTEM = "list_only_ecosystem"
    UNSUPPORTED_ECOSYSTEM_SEMANTICS = "unsupported_ecosystem_semantics"
    GIT_RANGE_NOT_EVALUATED = "git_range_not_evaluated"
    UNSUPPORTED_RANGE_TYPE = "unsupported_range_type"
    RANGE_BOUND_UNPARSEABLE = "range_bound_unparseable"
    VERSIONS_LIST_TRUNCATED = "versions_list_truncated"
    SOURCE_RANGE_MALFORMED = "source_range_malformed"              # RW-16: malformed OSV range kept as unknown
    NO_APPLICABILITY_DATA = "no_applicability_data"
    # NVD / CPE evaluation
    CPE_SOURCE_UNVERIFIED = "cpe_source_unverified"
    CPE_VERSION_UNSPECIFIED = "cpe_version_unspecified"
    CPE_VERSION_NOT_COMPARABLE = "cpe_version_not_comparable"
    CPE_ATTRIBUTE_UNSPECIFIED = "cpe_attribute_unspecified"
    CPE_ATTRIBUTE_MISMATCH = "cpe_attribute_mismatch"
    CPE_WILDCARD_PATTERN_NOT_SUPPORTED = "cpe_wildcard_pattern_not_supported"
    CPE_EXACT_VERSION_MATCH = "cpe_exact_version_match"
    VERSION_WITHIN_NVD_BOUNDS = "version_within_nvd_bounds"
    VERSION_OUTSIDE_NVD_BOUNDS = "version_outside_nvd_bounds"
    VERSION_CONFLICT_WITH_CPE = "version_conflict_with_cpe"
    NVD_CONFIGURATION_REQUIRES_ADDITIONAL_CONDITIONS = "nvd_configuration_requires_additional_conditions"
    NVD_NEGATED_CONFIGURATION = "nvd_negated_configuration"
    NVD_MATCH_CRITERIA_UNSUPPORTED = "nvd_match_criteria_unsupported"
    NVD_MATCH_CRITERIA_UNPARSEABLE = "nvd_match_criteria_unparseable"  # RW-16: identity known, criteria not parseable
    # record state
    RECORD_WITHDRAWN = "record_withdrawn"


# Undetermined OSV outcomes that still leave the identity established (PROBABLE)
# versus those that mean the data is insufficient.
PROBABLE_WHEN_UNDETERMINED = frozenset({
    Reason.GIT_RANGE_NOT_EVALUATED, Reason.UNSUPPORTED_RANGE_TYPE, Reason.RANGE_BOUND_UNPARSEABLE,
})
