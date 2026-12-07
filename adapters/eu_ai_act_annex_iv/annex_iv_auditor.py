"""Deterministic EU AI Act (EU) 2024/1689 Annex IV Section Auditors & Gap-Scoring Verifier.

Zero external Python dependencies: pure Python 3.10+ stdlib.
Provides:
  - Dedicated deterministic auditors for all 9 statutory Annex IV technical
    documentation sections (Annex IV(1) through Annex IV(9)) and 23 mandatory
    evidence controls.
  - Strict fail-closed missing-evidence, placeholder-digest, empty-file,
    duplicate-digest, inline-content/file-artifact SHA-256, and cross-article
    consistency checks.
  - Exact weighted completeness & gap scoring (0.00-100.00, weights summing to 100).
  - Canonical SHA-256 report digest and tamper-evident sealed-report verification.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import math
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Sequence

from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import hash_file_sha256, merkle_root_hex

ANNEX_IV_AUDIT_SCHEMA = "eu.ai_act.2024_1689.annex_iv_audit.v1"
REPORT_SEAL_SCHEMA = "eu.ai_act.2024_1689.sealed_report.v1"

MIN_SUMMARY_CHARS = 12
MIN_ART12_LOG_RETENTION_DAYS = 180

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_EMPTY_BYTES_SHA256 = sha256_hex(b"")

_PLACEHOLDER_DIGESTS = frozenset({
    _EMPTY_BYTES_SHA256,
    "0123456789abcdef" * 4,
    "fedcba9876543210" * 4,
    "deadbeef" * 8,
    "cafebabe" * 8,
    "12345678" * 8,
})

_PLACEHOLDER_SUMMARIES = frozenset({
    "tbd",
    "todo",
    "n/a",
    "na",
    "none",
    "null",
    "placeholder",
    "pending",
    "draft",
    "wip",
    "coming soon",
    "to be determined",
    "to be completed",
    "not applicable",
    "missing",
    "unknown",
    "lorem ipsum",
    "xxx",
    "test",
})

_PLACEHOLDER_PREFIXES = (
    "tbd:",
    "todo:",
    "placeholder:",
    "draft:",
    "[tbd]",
    "[todo]",
    "[placeholder]",
)

ART5_PROHIBITED_PRACTICES = frozenset({
    "subliminal_manipulation",
    "vulnerability_exploitation",
    "social_scoring",
    "predictive_policing_profiling_only",
    "untargeted_facial_scraping",
    "workplace_education_emotion_inference",
    "biometric_categorisation_sensitive",
    "realtime_remote_biometric_public_unexempt",
})


@dataclass(frozen=True)
class AnnexIVControlSpec:
    control_id: str
    annex_clause: str
    description: str
    remediation: str


@dataclass(frozen=True)
class AnnexIVSectionSpec:
    section_id: str
    annex_clause: str
    title: str
    related_articles: tuple[str, ...]
    weight: int
    required_controls: tuple[AnnexIVControlSpec, ...]


ANNEX_IV_SECTION_SPECS: tuple[AnnexIVSectionSpec, ...] = (
    AnnexIVSectionSpec(
        section_id="1_general_description",
        annex_clause="Annex IV(1)",
        title="General Description of the AI System",
        related_articles=("Art. 11", "Art. 13"),
        weight=10,
        required_controls=(
            AnnexIVControlSpec(
                control_id="intended_purpose_and_version",
                annex_clause="Annex IV(1)(a)",
                description="Intended purpose, provider identity, system version, and lineage to previous versions.",
                remediation="Provide signed digest and summary of the intended purpose and version lineage specification.",
            ),
            AnnexIVControlSpec(
                control_id="hardware_software_interfaces",
                annex_clause="Annex IV(1)(b)-(e)",
                description="Hardware/software interaction, firmware/software versions, market form, and runtime hardware.",
                remediation="Document external hardware/software interfaces, deployment form, and runtime requirements.",
            ),
            AnnexIVControlSpec(
                control_id="instructions_for_use_art13",
                annex_clause="Annex IV(1)(g)-(h)",
                description="Deployer user-interface description and Article 13 instructions for use.",
                remediation="Attach Article 13 deployer instructions for use and installation/interface documentation.",
            ),
        ),
    ),
    AnnexIVSectionSpec(
        section_id="2_design_and_development",
        annex_clause="Annex IV(2)",
        title="Design Specifications, Development Process & Data Governance",
        related_articles=("Art. 10", "Art. 11", "Art. 14", "Art. 15"),
        weight=16,
        required_controls=(
            AnnexIVControlSpec(
                control_id="architecture_and_algorithms",
                annex_clause="Annex IV(2)(a)-(c)",
                description="Development steps, general logic, algorithms, architecture, and third-party components.",
                remediation="Supply architecture blueprint, algorithm rationale, and third-party component inventory.",
            ),
            AnnexIVControlSpec(
                control_id="training_validation_data_governance_art10",
                annex_clause="Annex IV(2)(d)",
                description="Article 10 datasheets covering training, validation, and testing provenance, labelling, and bias mitigation.",
                remediation="Provide Article 10 dataset datasheets, provenance records, and bias examination/mitigation evidence.",
            ),
            AnnexIVControlSpec(
                control_id="validation_testing_logs_and_metrics",
                annex_clause="Annex IV(2)(g)",
                description="Validation and testing procedures, test datasets, main metrics, and dated/signed test reports.",
                remediation="Attach dated and signed validation/testing reports covering accuracy, robustness, and non-discrimination.",
            ),
            AnnexIVControlSpec(
                control_id="cybersecurity_design_controls_art15",
                annex_clause="Annex IV(2)(h)",
                description="Article 15(5) cybersecurity resilience and adversarial robustness controls.",
                remediation="Document threat model, adversarial testing, and Article 15(5) cybersecurity controls.",
            ),
        ),
    ),
    AnnexIVSectionSpec(
        section_id="3_monitoring_functioning_control",
        annex_clause="Annex IV(3)",
        title="Monitoring, Functioning & Control of the AI System",
        related_articles=("Art. 11", "Art. 14"),
        weight=10,
        required_controls=(
            AnnexIVControlSpec(
                control_id="capabilities_and_limitations",
                annex_clause="Annex IV(3)",
                description="Capabilities, operational bounds, and expected degrees of accuracy for specific groups.",
                remediation="Document system capabilities, operating boundaries, and known performance limitations.",
            ),
            AnnexIVControlSpec(
                control_id="foreseeable_unintended_outcomes_and_risks",
                annex_clause="Annex IV(3)",
                description="Foreseeable unintended outcomes and sources of risks to health, safety, and fundamental rights.",
                remediation="Provide analysis of foreseeable misuse, unintended outcomes, and fundamental-rights risk sources.",
            ),
            AnnexIVControlSpec(
                control_id="human_oversight_interpretation_measures_art14",
                annex_clause="Annex IV(3)",
                description="Article 14 human oversight measures and technical features enabling output interpretation.",
                remediation="Document verified human-in-the-loop override, stop button, and output interpretability controls.",
            ),
        ),
    ),
    AnnexIVSectionSpec(
        section_id="4_performance_metrics",
        annex_clause="Annex IV(4)",
        title="Appropriateness of Performance Metrics",
        related_articles=("Art. 11", "Art. 15"),
        weight=10,
        required_controls=(
            AnnexIVControlSpec(
                control_id="metric_appropriateness_rationale",
                annex_clause="Annex IV(4)",
                description="Justification that selected accuracy and calibration metrics fit the specific high-risk use case.",
                remediation="Provide technical rationale justifying why chosen performance metrics fit the target domain.",
            ),
            AnnexIVControlSpec(
                control_id="subgroup_accuracy_and_thresholds",
                annex_clause="Annex IV(4)",
                description="Minimum acceptance thresholds and disaggregated subgroup performance evaluation.",
                remediation="Supply acceptance thresholds and disaggregated subgroup accuracy/fairness evaluation records.",
            ),
        ),
    ),
    AnnexIVSectionSpec(
        section_id="5_risk_management_art9",
        annex_clause="Annex IV(5)",
        title="Article 9 Risk Management System",
        related_articles=("Art. 5", "Art. 9"),
        weight=14,
        required_controls=(
            AnnexIVControlSpec(
                control_id="risk_identification_and_estimation",
                annex_clause="Annex IV(5)",
                description="Identification and estimation of known and reasonably foreseeable health, safety, and rights risks.",
                remediation="Provide Article 9(2) hazard/risk identification and likelihood-severity estimation evidence.",
            ),
            AnnexIVControlSpec(
                control_id="risk_mitigation_and_residual_risk_acceptance",
                annex_clause="Annex IV(5)",
                description="Risk management measures adopted and documented residual risk acceptability determination.",
                remediation="Document Article 9(5) risk mitigations and formal residual-risk sign-off.",
            ),
            AnnexIVControlSpec(
                control_id="risk_testing_validation_record",
                annex_clause="Annex IV(5)",
                description="Article 9(6)-(8) pre-market testing verifying consistent compliance with risk thresholds.",
                remediation="Attach pre-market risk-mitigation verification test logs and acceptance sign-offs.",
            ),
        ),
    ),
    AnnexIVSectionSpec(
        section_id="6_lifecycle_changes",
        annex_clause="Annex IV(6)",
        title="Lifecycle Changes & Modification Governance",
        related_articles=("Art. 11", "Art. 43"),
        weight=8,
        required_controls=(
            AnnexIVControlSpec(
                control_id="version_change_log",
                annex_clause="Annex IV(6)",
                description="Traceable record of relevant changes made by the provider across the AI system lifecycle.",
                remediation="Maintain an immutable version change log linking releases to technical dossier updates.",
            ),
            AnnexIVControlSpec(
                control_id="substantial_modification_assessment",
                annex_clause="Annex IV(6)",
                description="Article 43(4) assessment determining whether changes trigger fresh conformity assessment.",
                remediation="Attach documented substantial-modification threshold analysis for the current release.",
            ),
        ),
    ),
    AnnexIVSectionSpec(
        section_id="7_harmonised_standards",
        annex_clause="Annex IV(7)",
        title="Harmonised Standards & Common Specifications",
        related_articles=("Art. 40", "Art. 41"),
        weight=8,
        required_controls=(
            AnnexIVControlSpec(
                control_id="applied_standards_or_common_specs",
                annex_clause="Annex IV(7)",
                description="List of OJEU harmonised standards or Article 41 common specifications applied in full or in part.",
                remediation="Enumerate all applied harmonised standards or common specifications with edition identifiers.",
            ),
            AnnexIVControlSpec(
                control_id="conformity_solutions_mapping",
                annex_clause="Annex IV(7)",
                description="Technical solutions mapping demonstrating Chapter III Section 2 compliance where standards are partial.",
                remediation="Provide clause-by-clause mapping of adopted technical solutions to Articles 8-15.",
            ),
        ),
    ),
    AnnexIVSectionSpec(
        section_id="8_eu_doc_copy_annex_v",
        annex_clause="Annex IV(8)",
        title="Copy of the EU Declaration of Conformity (Annex V)",
        related_articles=("Art. 47", "Annex V"),
        weight=12,
        required_controls=(
            AnnexIVControlSpec(
                control_id="annex_v_declaration_copy",
                annex_clause="Annex IV(8)",
                description="Signed copy of the Article 47 / Annex V EU Declaration of Conformity.",
                remediation="Include the complete Article 47 / Annex V EU Declaration of Conformity digest and summary.",
            ),
            AnnexIVControlSpec(
                control_id="signatory_and_conformity_route_reference",
                annex_clause="Annex IV(8)",
                description="Authorized signatory identity and conformity assessment route (Annex VI or Notified Body Annex VII).",
                remediation="Document authorized signatory identity, date/place of issue, and conformity assessment route.",
            ),
        ),
    ),
    AnnexIVSectionSpec(
        section_id="9_post_market_monitoring_art72",
        annex_clause="Annex IV(9)",
        title="Article 72 Post-Market Monitoring & Incident Reporting",
        related_articles=("Art. 12", "Art. 19", "Art. 72", "Art. 73"),
        weight=12,
        required_controls=(
            AnnexIVControlSpec(
                control_id="post_market_monitoring_plan_art72",
                annex_clause="Annex IV(9)",
                description="Article 72(3) post-market monitoring plan for continuous collection and analysis of performance data.",
                remediation="Attach the Article 72(3) post-market monitoring plan integrated with Article 12 automatic logging.",
            ),
            AnnexIVControlSpec(
                control_id="serious_incident_reporting_art73",
                annex_clause="Annex IV(9)",
                description="Article 73 serious incident escalation and market surveillance authority notification procedure.",
                remediation="Document Article 73 serious incident detection, 2/10/15-day reporting SLAs, and corrective actions.",
            ),
        ),
    ),
)

ANNEX_IV_SPEC_MAP: dict[str, AnnexIVSectionSpec] = {
    spec.section_id: spec for spec in ANNEX_IV_SECTION_SPECS
}
ANNEX_IV_REQUIRED_SECTIONS: tuple[str, ...] = tuple(
    spec.section_id for spec in ANNEX_IV_SECTION_SPECS
)
ANNEX_IV_TOTAL_WEIGHT: int = sum(spec.weight for spec in ANNEX_IV_SECTION_SPECS)
ANNEX_IV_TOTAL_CONTROLS: int = sum(len(spec.required_controls) for spec in ANNEX_IV_SECTION_SPECS)

assert ANNEX_IV_TOTAL_WEIGHT == 100, "Annex IV section weights must sum to exactly 100"


def is_strict_true(value: Any) -> bool:
    """Fail-closed boolean check: only literal Python True passes (rejects 'false', 1, etc.)."""
    return value is True


def parse_strict_int(value: Any) -> int | None:
    """Accept only non-boolean integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def parse_strict_unit_float(value: Any) -> float | None:
    """Accept only finite numeric values in [0.0, 1.0] (rejects bool, str, NaN, Inf)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    f = float(value)
    if not math.isfinite(f) or f < 0.0 or f > 1.0:
        return None
    return f


def parse_capability_flags(raw: Any) -> tuple[set[str] | None, str | None]:
    """Fail-closed parser for capability_flags (prevents string-iteration Art. 5 bypass)."""
    if raw is None:
        return set(), None
    if isinstance(raw, (str, bytes, Mapping)) or not isinstance(raw, (list, tuple, set, frozenset)):
        return None, "ART5_CAPABILITY_FLAGS_INVALID_TYPE"
    normalized: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            return None, "ART5_CAPABILITY_FLAGS_INVALID_ELEMENT"
        normalized.add(item.strip().lower())
    return normalized, None


def validate_sha256_digest(raw: Any) -> tuple[bool, str, str]:
    """Validate a 64-char SHA-256 hex digest and reject trivial/empty placeholders."""
    if not isinstance(raw, str):
        return False, "", "INVALID_SHA256_TYPE"
    digest = raw.strip().lower()
    if not digest:
        return False, "", "MISSING_SHA256"
    if not _HEX64_RE.match(digest):
        return False, "", "INVALID_SHA256_FORMAT"
    if digest == _EMPTY_BYTES_SHA256:
        return False, "", "EMPTY_CONTENT_SHA256"
    if len(set(digest)) == 1 or digest in _PLACEHOLDER_DIGESTS:
        return False, "", "PLACEHOLDER_SHA256"
    return True, digest, "OK"


def validate_summary_text(raw: Any) -> tuple[bool, str, str]:
    """Validate substantive evidence summary text, rejecting blank/placeholder strings."""
    if not isinstance(raw, str):
        return False, "", "INVALID_SUMMARY_TYPE"
    cleaned = " ".join(raw.strip().split())
    if not cleaned:
        return False, "", "MISSING_SUMMARY"
    lowered = cleaned.lower().rstrip(".:;!-")
    if lowered in _PLACEHOLDER_SUMMARIES or any(lowered.startswith(p) for p in _PLACEHOLDER_PREFIXES):
        return False, "", "PLACEHOLDER_SUMMARY"
    if len(cleaned) < MIN_SUMMARY_CHARS:
        return False, "", "SUMMARY_TOO_SHORT"
    return True, cleaned, "OK"


def _verify_optional_content_and_artifact(
    item: Mapping[str, Any],
    declared_sha256: str,
    *,
    evidence_root: Path | None = None,
) -> tuple[bool, str, str]:
    """Verify inline `content` and/or on-disk `artifact_path` match `declared_sha256`."""
    if "content" in item and item["content"] is not None:
        raw_content = item["content"]
        if not isinstance(raw_content, str):
            return False, "INVALID_INLINE_CONTENT_TYPE", "Inline evidence content must be a UTF-8 string."
        if not raw_content.strip():
            return False, "EMPTY_INLINE_CONTENT", "Inline evidence content must not be empty or whitespace."
        computed = sha256_hex(raw_content.encode("utf-8"))
        if computed != declared_sha256:
            return (
                False,
                "CONTENT_SHA256_MISMATCH",
                f"Inline content SHA-256 ({computed[:16]}...) does not match declared sha256 ({declared_sha256[:16]}...).",
            )

    if "artifact_path" in item and item["artifact_path"] is not None:
        raw_path = item["artifact_path"]
        if not isinstance(raw_path, str) or not raw_path.strip():
            return False, "INVALID_ARTIFACT_PATH", "artifact_path must be a non-empty relative or file path string."
        rel = Path(raw_path.strip())
        if ".." in rel.parts:
            return False, "ARTIFACT_PATH_TRAVERSAL_REJECTED", f"Path traversal rejected in artifact_path '{raw_path}'."
        if evidence_root is not None:
            root_resolved = Path(evidence_root).resolve()
            candidate = (root_resolved / rel).resolve() if not rel.is_absolute() else rel.resolve()
            if not candidate.is_relative_to(root_resolved):
                return (
                    False,
                    "ARTIFACT_PATH_OUTSIDE_EVIDENCE_ROOT",
                    f"artifact_path '{raw_path}' resolves outside evidence_root.",
                )
        else:
            candidate = rel.resolve()
        if not candidate.is_file():
            return False, "ARTIFACT_FILE_MISSING", f"Referenced evidence artifact file not found: '{raw_path}'."
        if candidate.stat().st_size == 0:
            return False, "ARTIFACT_FILE_EMPTY", f"Referenced evidence artifact file is empty (0 bytes): '{raw_path}'."
        file_sha = hash_file_sha256(candidate)
        if file_sha != declared_sha256:
            return (
                False,
                "ARTIFACT_SHA256_MISMATCH",
                f"Artifact '{raw_path}' SHA-256 ({file_sha[:16]}...) does not match declared sha256 ({declared_sha256[:16]}...).",
            )

    return True, "OK", ""


def _make_gap(
    *,
    section_id: str,
    annex_clause: str,
    control_id: str,
    code: str,
    detail: str,
    remediation: str,
    severity: str = "CRITICAL",
) -> dict[str, Any]:
    gap_id = f"GAP-ANNEX_IV-{section_id.upper()}-{control_id.upper()}-{code.upper()}"
    return {
        "gap_id": gap_id,
        "section_id": section_id,
        "annex_clause": annex_clause,
        "control_id": control_id,
        "code": code,
        "severity": severity,
        "fail_closed": True,
        "detail": detail,
        "remediation": remediation,
    }


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _evaluate_section_cross_checks(
    section_id: str,
    package: Mapping[str, Any],
    *,
    log_check: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Run deterministic statutory cross-checks linking Annex IV sections to Articles 5-73."""
    checks: list[dict[str, Any]] = []

    def add_check(check_id: str, passed: bool, code: str, detail: str, remediation: str) -> None:
        checks.append({
            "check_id": check_id,
            "passed": bool(passed),
            "code": "OK" if passed else code,
            "detail": detail,
            "remediation": remediation,
        })

    if section_id == "1_general_description":
        id_ok = (
            _non_empty_str(package.get("system_id"))
            and _non_empty_str(package.get("system_name"))
            and _non_empty_str(package.get("system_version"))
        )
        add_check(
            "system_identity_declared",
            id_ok,
            "ANNEX_IV_SEC1_MISSING_SYSTEM_IDENTITY",
            "system_id, system_name, and system_version must all be declared non-empty strings.",
            "Declare non-empty system_id, system_name, and system_version in the AI Act package.",
        )
        cat_ok = _non_empty_str(package.get("high_risk_category"))
        add_check(
            "high_risk_category_declared",
            cat_ok,
            "ANNEX_IV_SEC1_MISSING_HIGH_RISK_CATEGORY",
            "high_risk_category must classify the Annex I or Annex III high-risk domain.",
            "Declare an explicit Annex I or Annex III high_risk_category.",
        )

    elif section_id == "2_design_and_development":
        metrics = package.get("art15_metrics")
        metrics_map = metrics if isinstance(metrics, Mapping) else {}
        add_check(
            "art15_robustness_verified",
            is_strict_true(metrics_map.get("adversarial_robustness_tested")),
            "ANNEX_IV_SEC2_UNVERIFIED_ROBUSTNESS",
            "Article 15 adversarial_robustness_tested must be explicitly true.",
            "Complete adversarial robustness testing and set art15_metrics.adversarial_robustness_tested=true.",
        )
        add_check(
            "art15_cybersecurity_verified",
            is_strict_true(metrics_map.get("cybersecurity_resilience_tested")),
            "ANNEX_IV_SEC2_UNVERIFIED_CYBERSECURITY",
            "Article 15(5) cybersecurity_resilience_tested must be explicitly true.",
            "Complete cybersecurity resilience testing and set art15_metrics.cybersecurity_resilience_tested=true.",
        )

    elif section_id == "3_monitoring_functioning_control":
        oversight = package.get("art14_human_oversight")
        oversight_map = oversight if isinstance(oversight, Mapping) else {}
        add_check(
            "art14_stop_button_verified",
            is_strict_true(oversight_map.get("stop_button_verified")),
            "ANNEX_IV_SEC3_MISSING_STOP_BUTTON",
            "Article 14(4)(e) stop_button_verified must be explicitly true.",
            "Verify emergency stop / safe-state interruption mechanism and set stop_button_verified=true.",
        )
        add_check(
            "art14_human_override_enabled",
            is_strict_true(oversight_map.get("human_override_enabled")),
            "ANNEX_IV_SEC3_MISSING_HUMAN_OVERRIDE",
            "Article 14(4)(d) human_override_enabled must be explicitly true.",
            "Enable and verify human override controls and set human_override_enabled=true.",
        )

    elif section_id == "4_performance_metrics":
        metrics = package.get("art15_metrics")
        metrics_map = metrics if isinstance(metrics, Mapping) else {}
        acc = parse_strict_unit_float(metrics_map.get("accuracy_score"))
        min_acc = parse_strict_unit_float(metrics_map.get("min_required_accuracy", 0.90))
        acc_ok = acc is not None and min_acc is not None and min_acc > 0.0 and acc >= min_acc
        add_check(
            "art15_accuracy_threshold_met",
            acc_ok,
            "ANNEX_IV_SEC4_ACCURACY_THRESHOLD_FAILED",
            "Article 15 accuracy_score must be a finite value in [0,1] meeting min_required_accuracy (>0).",
            "Provide finite numeric accuracy_score >= min_required_accuracy within [0.0, 1.0].",
        )

    elif section_id == "5_risk_management_art9":
        caps, cap_err = parse_capability_flags(package.get("capability_flags"))
        art5_ok = cap_err is None and caps is not None and len(caps & ART5_PROHIBITED_PRACTICES) == 0
        add_check(
            "art5_zero_prohibited_practices",
            art5_ok,
            "ANNEX_IV_SEC5_ART5_PROHIBITED_OR_INVALID_FLAGS",
            "System must declare valid capability_flags with zero Article 5 prohibited AI practices.",
            "Remove all Article 5 prohibited practices and provide capability_flags as a list of strings.",
        )
        risk_reg = package.get("art9_risk_register")
        if risk_reg is None:
            reg_ok = True
            reg_detail = "No unmitigated residual risks detected in optional art9_risk_register."
        elif not isinstance(risk_reg, (list, tuple)) or len(risk_reg) == 0:
            reg_ok = False
            reg_detail = "Provided art9_risk_register must be a non-empty list of risk objects."
        else:
            reg_ok = True
            reg_detail = "All entries in art9_risk_register have documented mitigation and acceptable residual risk."
            for r in risk_reg:
                if not isinstance(r, Mapping):
                    reg_ok = False
                    reg_detail = "art9_risk_register contains a non-object entry."
                    break
                sev = str(r.get("residual_risk") or "").strip().lower()
                if not is_strict_true(r.get("mitigated")) or sev in {"high", "critical", "unacceptable", ""}:
                    reg_ok = False
                    reg_detail = (
                        f"Risk '{r.get('risk_id', 'unknown')}' is unmitigated or retains unacceptable residual_risk='{sev}'."
                    )
                    break
        add_check(
            "art9_residual_risks_controlled",
            reg_ok,
            "ANNEX_IV_SEC5_UNMITIGATED_ART9_RISK",
            reg_detail,
            "Ensure every Article 9 risk register entry is mitigated with low/acceptable residual_risk.",
        )

    elif section_id == "6_lifecycle_changes":
        add_check(
            "system_version_declared",
            _non_empty_str(package.get("system_version")),
            "ANNEX_IV_SEC6_MISSING_SYSTEM_VERSION",
            "system_version must be declared to anchor lifecycle change lineage.",
            "Declare an explicit semantic/release system_version.",
        )
        lc = package.get("lifecycle_changes")
        if lc is None:
            lc_ok = True
            lc_detail = "Optional lifecycle_changes array not supplied; section evidence governs change control."
        elif not isinstance(lc, (list, tuple)) or len(lc) == 0:
            lc_ok = False
            lc_detail = "Provided lifecycle_changes must be a non-empty list of change records."
        else:
            lc_ok = all(
                isinstance(c, Mapping) and _non_empty_str(c.get("version")) and _non_empty_str(c.get("change_summary"))
                for c in lc
            )
            lc_detail = (
                "All lifecycle_changes records include version and change_summary."
                if lc_ok
                else "Each lifecycle_changes record must include non-empty version and change_summary."
            )
        add_check(
            "lifecycle_change_records_valid",
            lc_ok,
            "ANNEX_IV_SEC6_INVALID_LIFECYCLE_RECORDS",
            lc_detail,
            "Provide valid version and change_summary fields for each lifecycle_changes record.",
        )

    elif section_id == "7_harmonised_standards":
        std_ok, _, _ = validate_summary_text(package.get("harmonised_standards"))
        add_check(
            "harmonised_standards_declared",
            std_ok,
            "ANNEX_IV_SEC7_MISSING_HARMONISED_STANDARDS_DECL",
            "harmonised_standards must declare substantive OJEU harmonised standards or common specifications.",
            "Populate harmonised_standards with applied ISO/IEC, CEN-CENELEC, or Article 41 common specifications.",
        )

    elif section_id == "8_eu_doc_copy_annex_v":
        required_doc = ("system_name", "system_version", "provider_name_and_address", "signatory_identity")
        missing_doc = [f for f in required_doc if not _non_empty_str(package.get(f))]
        add_check(
            "annex_v_mandatory_fields_complete",
            len(missing_doc) == 0,
            "ANNEX_IV_SEC8_INCOMPLETE_ANNEX_V_FIELDS",
            (
                "All mandatory Annex V EU Declaration of Conformity fields are present."
                if not missing_doc
                else f"Missing mandatory Annex V DoC fields: {', '.join(missing_doc)}."
            ),
            "Populate system_name, system_version, provider_name_and_address, and signatory_identity.",
        )

    elif section_id == "9_post_market_monitoring_art72":
        if log_check is not None:
            logs_ok = is_strict_true(log_check.get("valid")) and (parse_strict_int(log_check.get("count")) or 0) >= 1
        else:
            raw_logs = package.get("art12_event_logs")
            logs_ok = isinstance(raw_logs, (list, tuple)) and len(raw_logs) >= 1
        add_check(
            "art12_log_chain_valid",
            logs_ok,
            "ANNEX_IV_SEC9_ART12_LOG_CHAIN_INVALID",
            "Article 12 automatic event log chain must be non-empty and cryptographically valid.",
            "Provide a valid, hash-chained, monotonic Article 12 event log sequence.",
        )
        retention = parse_strict_int(package.get("art12_log_retention_days"))
        ret_ok = retention is not None and retention >= MIN_ART12_LOG_RETENTION_DAYS
        add_check(
            "art19_log_retention_compliant",
            ret_ok,
            "ANNEX_IV_SEC9_ART19_RETENTION_TOO_SHORT",
            f"Article 19(1) requires integer art12_log_retention_days >= {MIN_ART12_LOG_RETENTION_DAYS} days.",
            f"Configure automatic log retention for at least {MIN_ART12_LOG_RETENTION_DAYS} days (6 months).",
        )

    return checks


def _audit_single_section(
    spec: AnnexIVSectionSpec,
    package: Mapping[str, Any],
    *,
    log_check: Mapping[str, Any] | None = None,
    evidence_root: Path | None = None,
    duplicate_section_digests: frozenset[str] = frozenset(),
    duplicate_control_digests: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Deterministically audit one Annex IV technical documentation section (fail-closed)."""
    annex_iv = package.get("annex_iv_sections")
    section_obj = annex_iv.get(spec.section_id) if isinstance(annex_iv, Mapping) else None
    cross_checks = _evaluate_section_cross_checks(spec.section_id, package, log_check=log_check)

    gaps: list[dict[str, Any]] = []
    controls_report: dict[str, dict[str, Any]] = {}
    verified_control_leaves: list[tuple[str, str]] = []

    if not isinstance(section_obj, Mapping):
        gaps.append(
            _make_gap(
                section_id=spec.section_id,
                annex_clause=spec.annex_clause,
                control_id="section_document",
                code="ANNEX_IV_MISSING_SECTION",
                detail=f"Mandatory {spec.annex_clause} section '{spec.section_id}' is missing or not a mapping.",
                remediation=f"Provide a complete '{spec.section_id}' object with sha256, summary, and all required evidence controls.",
            )
        )
        for ctrl in spec.required_controls:
            controls_report[ctrl.control_id] = {
                "control_id": ctrl.control_id,
                "annex_clause": ctrl.annex_clause,
                "passed": False,
                "status": "MISSING",
                "sha256": "",
                "code": "ANNEX_IV_MISSING_SECTION",
            }
            gaps.append(
                _make_gap(
                    section_id=spec.section_id,
                    annex_clause=ctrl.annex_clause,
                    control_id=ctrl.control_id,
                    code="ANNEX_IV_MISSING_EVIDENCE_CONTROL",
                    detail=f"Missing mandatory {ctrl.annex_clause} evidence control '{ctrl.control_id}' (parent section missing).",
                    remediation=ctrl.remediation,
                )
            )
        for chk in cross_checks:
            if not chk["passed"]:
                gaps.append(
                    _make_gap(
                        section_id=spec.section_id,
                        annex_clause=spec.annex_clause,
                        control_id=chk["check_id"],
                        code=chk["code"],
                        detail=chk["detail"],
                        remediation=chk["remediation"],
                    )
                )
        gaps.sort(key=lambda g: (g["section_id"], g["control_id"], g["code"]))
        return {
            "section_id": spec.section_id,
            "annex_clause": spec.annex_clause,
            "title": spec.title,
            "related_articles": list(spec.related_articles),
            "weight": spec.weight,
            "earned_points": 0.0,
            "gap_points": float(spec.weight),
            "completeness_pct": 0.0,
            "passed": False,
            "status": "MISSING",
            "section_sha256": "",
            "evidence_merkle_root": merkle_root_hex([]),
            "controls_verified_cnt": 0,
            "controls_required_cnt": len(spec.required_controls),
            "controls": controls_report,
            "cross_checks": cross_checks,
            "gaps": gaps,
        }

    # 1. Section Header Checks (3 checks: sha256 valid + binding, sha256 unique, summary substantive)
    integrity_failure = False
    sha_ok, sec_sha, sha_code = validate_sha256_digest(section_obj.get("sha256"))
    if sha_ok:
        bind_ok, bind_code, bind_detail = _verify_optional_content_and_artifact(
            section_obj, sec_sha, evidence_root=evidence_root
        )
        if not bind_ok:
            sha_ok = False
            sha_code = bind_code
            integrity_failure = True
            gaps.append(
                _make_gap(
                    section_id=spec.section_id,
                    annex_clause=spec.annex_clause,
                    control_id="section_document",
                    code=f"ANNEX_IV_SECTION_{bind_code}",
                    detail=bind_detail,
                    remediation="Ensure section sha256 matches the exact UTF-8 inline content or referenced artifact file.",
                )
            )
    else:
        integrity_failure = True
        gaps.append(
            _make_gap(
                section_id=spec.section_id,
                annex_clause=spec.annex_clause,
                control_id="section_document",
                code=f"ANNEX_IV_SECTION_{sha_code}",
                detail=f"Section '{spec.section_id}' has invalid or placeholder sha256 ({sha_code}).",
                remediation="Compute a real 64-char SHA-256 hex digest over the non-empty section dossier artifact.",
            )
        )

    sha_unique_ok = sha_ok and (sec_sha not in duplicate_section_digests)
    if sha_ok and not sha_unique_ok:
        integrity_failure = True
        gaps.append(
            _make_gap(
                section_id=spec.section_id,
                annex_clause=spec.annex_clause,
                control_id="section_document",
                code="ANNEX_IV_DUPLICATE_SECTION_SHA256",
                detail=f"Section '{spec.section_id}' reuses a sha256 digest duplicated across multiple Annex IV sections.",
                remediation="Provide a distinct, section-specific technical documentation artifact for each Annex IV section.",
            )
        )

    sum_ok, _, sum_code = validate_summary_text(section_obj.get("summary"))
    if not sum_ok:
        gaps.append(
            _make_gap(
                section_id=spec.section_id,
                annex_clause=spec.annex_clause,
                control_id="section_summary",
                code=f"ANNEX_IV_SECTION_{sum_code}",
                detail=f"Section '{spec.section_id}' summary failed validation ({sum_code}).",
                remediation=f"Provide a substantive non-placeholder summary (>= {MIN_SUMMARY_CHARS} chars) describing {spec.title}.",
            )
        )

    # 2. Required Evidence Controls Audit (strict fail-closed on missing/invalid/duplicate evidence)
    raw_evidence = section_obj.get("evidence")
    evidence_map = raw_evidence if isinstance(raw_evidence, Mapping) else {}
    within_section_counter: Counter[str] = Counter()
    if isinstance(raw_evidence, Mapping):
        for ctrl in spec.required_controls:
            c_item = evidence_map.get(ctrl.control_id)
            if isinstance(c_item, Mapping):
                c_ok, c_sha, _ = validate_sha256_digest(c_item.get("sha256"))
                if c_ok:
                    within_section_counter[c_sha] += 1
    effective_dup_controls = duplicate_control_digests | {
        d for d, cnt in within_section_counter.items() if cnt > 1
    }

    if not isinstance(raw_evidence, Mapping):
        gaps.append(
            _make_gap(
                section_id=spec.section_id,
                annex_clause=spec.annex_clause,
                control_id="section_evidence",
                code="ANNEX_IV_MISSING_SECTION_EVIDENCE_MAP",
                detail=f"Section '{spec.section_id}' is missing its mandatory 'evidence' mapping.",
                remediation="Populate section['evidence'] with verified SHA-256 digests and summaries for every required control.",
            )
        )

    controls_passed = 0
    for ctrl in spec.required_controls:
        c_item = evidence_map.get(ctrl.control_id)
        if not isinstance(c_item, Mapping):
            controls_report[ctrl.control_id] = {
                "control_id": ctrl.control_id,
                "annex_clause": ctrl.annex_clause,
                "passed": False,
                "status": "MISSING",
                "sha256": "",
                "code": "ANNEX_IV_MISSING_EVIDENCE_CONTROL",
            }
            gaps.append(
                _make_gap(
                    section_id=spec.section_id,
                    annex_clause=ctrl.annex_clause,
                    control_id=ctrl.control_id,
                    code="ANNEX_IV_MISSING_EVIDENCE_CONTROL",
                    detail=f"Missing mandatory {ctrl.annex_clause} evidence control '{ctrl.control_id}'.",
                    remediation=ctrl.remediation,
                )
            )
            continue

        c_issues: list[str] = []
        c_sha_ok, c_sha, c_sha_code = validate_sha256_digest(c_item.get("sha256"))
        if not c_sha_ok:
            integrity_failure = True
            c_issues.append(c_sha_code)
            gaps.append(
                _make_gap(
                    section_id=spec.section_id,
                    annex_clause=ctrl.annex_clause,
                    control_id=ctrl.control_id,
                    code=f"ANNEX_IV_EVIDENCE_{c_sha_code}",
                    detail=f"Control '{ctrl.control_id}' has invalid or placeholder sha256 ({c_sha_code}).",
                    remediation=ctrl.remediation,
                )
            )
        else:
            if c_sha in effective_dup_controls:
                integrity_failure = True
                c_issues.append("DUPLICATE_EVIDENCE_SHA256")
                gaps.append(
                    _make_gap(
                        section_id=spec.section_id,
                        annex_clause=ctrl.annex_clause,
                        control_id=ctrl.control_id,
                        code="ANNEX_IV_DUPLICATE_EVIDENCE_SHA256",
                        detail=f"Control '{ctrl.control_id}' reuses a sha256 digest already claimed by another evidence control.",
                        remediation="Attach a unique, control-specific evidence artifact with its own SHA-256 digest.",
                    )
                )
            c_bind_ok, c_bind_code, c_bind_detail = _verify_optional_content_and_artifact(
                c_item, c_sha, evidence_root=evidence_root
            )
            if not c_bind_ok:
                integrity_failure = True
                c_issues.append(c_bind_code)
                gaps.append(
                    _make_gap(
                        section_id=spec.section_id,
                        annex_clause=ctrl.annex_clause,
                        control_id=ctrl.control_id,
                        code=f"ANNEX_IV_EVIDENCE_{c_bind_code}",
                        detail=f"Control '{ctrl.control_id}': {c_bind_detail}",
                        remediation=ctrl.remediation,
                    )
                )

        c_sum_ok, _, c_sum_code = validate_summary_text(c_item.get("summary"))
        if not c_sum_ok:
            c_issues.append(c_sum_code)
            gaps.append(
                _make_gap(
                    section_id=spec.section_id,
                    annex_clause=ctrl.annex_clause,
                    control_id=ctrl.control_id,
                    code=f"ANNEX_IV_EVIDENCE_{c_sum_code}",
                    detail=f"Control '{ctrl.control_id}' summary failed validation ({c_sum_code}).",
                    remediation=ctrl.remediation,
                )
            )

        ctrl_passed = len(c_issues) == 0
        if ctrl_passed:
            controls_passed += 1
            verified_control_leaves.append((f"{spec.section_id}:{ctrl.control_id}", c_sha))
        controls_report[ctrl.control_id] = {
            "control_id": ctrl.control_id,
            "annex_clause": ctrl.annex_clause,
            "passed": ctrl_passed,
            "status": "PASS" if ctrl_passed else "FAIL",
            "sha256": c_sha if c_sha_ok else "",
            "code": "OK" if ctrl_passed else c_issues[0],
        }

    # 3. Statutory Cross-Checks
    cross_passed = 0
    for chk in cross_checks:
        if chk["passed"]:
            cross_passed += 1
        else:
            gaps.append(
                _make_gap(
                    section_id=spec.section_id,
                    annex_clause=spec.annex_clause,
                    control_id=chk["check_id"],
                    code=chk["code"],
                    detail=chk["detail"],
                    remediation=chk["remediation"],
                )
            )

    header_passed = int(sha_ok) + int(sha_unique_ok) + int(sum_ok)
    total_checks = 3 + len(spec.required_controls) + len(cross_checks)
    passed_checks = header_passed + controls_passed + cross_passed
    section_passed = len(gaps) == 0 and passed_checks == total_checks

    if section_passed:
        completeness_pct = 100.0
        earned_points = float(spec.weight)
        gap_points = 0.0
        status = "PASS"
    else:
        completeness_pct = round(100.0 * passed_checks / total_checks, 2)
        earned_points = round(spec.weight * passed_checks / total_checks, 2)
        gap_points = round(spec.weight - earned_points, 2)
        if integrity_failure:
            status = "FAILED_INTEGRITY"
        elif header_passed == 3 and controls_passed == len(spec.required_controls):
            status = "FAILED_CROSS_CHECK"
        else:
            status = "INCOMPLETE"

    gaps.sort(key=lambda g: (g["section_id"], g["control_id"], g["code"]))
    return {
        "section_id": spec.section_id,
        "annex_clause": spec.annex_clause,
        "title": spec.title,
        "related_articles": list(spec.related_articles),
        "weight": spec.weight,
        "earned_points": earned_points,
        "gap_points": gap_points,
        "completeness_pct": completeness_pct,
        "passed": section_passed,
        "status": status,
        "section_sha256": sec_sha if (sha_ok and sha_unique_ok) else "",
        "evidence_merkle_root": merkle_root_hex(verified_control_leaves),
        "controls_verified_cnt": controls_passed,
        "controls_required_cnt": len(spec.required_controls),
        "controls": controls_report,
        "cross_checks": cross_checks,
        "gaps": gaps,
    }


def _make_section_auditor(section_id: str) -> Callable[..., dict[str, Any]]:
    spec = ANNEX_IV_SPEC_MAP[section_id]

    def _auditor(
        package: Mapping[str, Any],
        *,
        log_check: Mapping[str, Any] | None = None,
        evidence_root: Path | None = None,
        duplicate_section_digests: frozenset[str] = frozenset(),
        duplicate_control_digests: frozenset[str] = frozenset(),
    ) -> dict[str, Any]:
        return _audit_single_section(
            spec,
            package,
            log_check=log_check,
            evidence_root=evidence_root,
            duplicate_section_digests=duplicate_section_digests,
            duplicate_control_digests=duplicate_control_digests,
        )

    _auditor.__name__ = f"audit_section_{section_id}"
    _auditor.__doc__ = f"Deterministic auditor for {spec.annex_clause}: {spec.title}."
    return _auditor


audit_section_1_general_description = _make_section_auditor("1_general_description")
audit_section_2_design_and_development = _make_section_auditor("2_design_and_development")
audit_section_3_monitoring_functioning_control = _make_section_auditor("3_monitoring_functioning_control")
audit_section_4_performance_metrics = _make_section_auditor("4_performance_metrics")
audit_section_5_risk_management_art9 = _make_section_auditor("5_risk_management_art9")
audit_section_6_lifecycle_changes = _make_section_auditor("6_lifecycle_changes")
audit_section_7_harmonised_standards = _make_section_auditor("7_harmonised_standards")
audit_section_8_eu_doc_copy_annex_v = _make_section_auditor("8_eu_doc_copy_annex_v")
audit_section_9_post_market_monitoring_art72 = _make_section_auditor("9_post_market_monitoring_art72")

SECTION_AUDITORS: dict[str, Callable[..., dict[str, Any]]] = {
    "1_general_description": audit_section_1_general_description,
    "2_design_and_development": audit_section_2_design_and_development,
    "3_monitoring_functioning_control": audit_section_3_monitoring_functioning_control,
    "4_performance_metrics": audit_section_4_performance_metrics,
    "5_risk_management_art9": audit_section_5_risk_management_art9,
    "6_lifecycle_changes": audit_section_6_lifecycle_changes,
    "7_harmonised_standards": audit_section_7_harmonised_standards,
    "8_eu_doc_copy_annex_v": audit_section_8_eu_doc_copy_annex_v,
    "9_post_market_monitoring_art72": audit_section_9_post_market_monitoring_art72,
}


def _find_duplicate_digests(annex_iv: Any) -> tuple[frozenset[str], frozenset[str]]:
    """Detect section-level and control-level SHA-256 reuse across all 9 Annex IV sections."""
    if not isinstance(annex_iv, Mapping):
        return frozenset(), frozenset()

    sec_counts: Counter[str] = Counter()
    ctrl_counts: Counter[str] = Counter()
    for spec in ANNEX_IV_SECTION_SPECS:
        sec_obj = annex_iv.get(spec.section_id)
        if not isinstance(sec_obj, Mapping):
            continue
        ok_s, d_s, _ = validate_sha256_digest(sec_obj.get("sha256"))
        if ok_s:
            sec_counts[d_s] += 1
        ev = sec_obj.get("evidence")
        if isinstance(ev, Mapping):
            for ctrl in spec.required_controls:
                c_obj = ev.get(ctrl.control_id)
                if isinstance(c_obj, Mapping):
                    ok_c, d_c, _ = validate_sha256_digest(c_obj.get("sha256"))
                    if ok_c:
                        ctrl_counts[d_c] += 1

    dup_secs = frozenset(d for d, cnt in sec_counts.items() if cnt > 1)
    dup_ctrls = frozenset(d for d, cnt in ctrl_counts.items() if cnt > 1)
    return dup_secs, dup_ctrls


def audit_annex_iv_documentation(
    package: Mapping[str, Any],
    *,
    log_check: Mapping[str, Any] | None = None,
    evidence_root: Path | None = None,
) -> dict[str, Any]:
    """Run all 9 deterministic Annex IV section auditors and compute completeness & gap scores."""
    annex_iv = package.get("annex_iv_sections")
    warnings: list[str] = []
    blockers: list[str] = []

    if not isinstance(annex_iv, Mapping):
        blockers.append("ANNEX_IV_SECTIONS_NOT_MAPPING")
    else:
        for key in sorted(str(k) for k in annex_iv.keys()):
            if key not in ANNEX_IV_SPEC_MAP:
                warnings.append(f"ANNEX_IV_UNKNOWN_SECTION_KEY:{key}")

    dup_secs, dup_ctrls = _find_duplicate_digests(annex_iv)

    sections_out: dict[str, dict[str, Any]] = {}
    section_merkle_leaves: list[tuple[str, str]] = []
    evidence_merkle_leaves: list[tuple[str, str]] = []
    all_gaps: list[dict[str, Any]] = []

    for spec in ANNEX_IV_SECTION_SPECS:
        auditor = SECTION_AUDITORS[spec.section_id]
        sec_res = auditor(
            package,
            log_check=log_check,
            evidence_root=evidence_root,
            duplicate_section_digests=dup_secs,
            duplicate_control_digests=dup_ctrls,
        )
        sections_out[spec.section_id] = sec_res
        if sec_res["passed"] and sec_res["section_sha256"]:
            section_merkle_leaves.append((f"annex_iv:{spec.section_id}", sec_res["section_sha256"]))
        for ctrl_id, ctrl_res in sec_res["controls"].items():
            if ctrl_res["passed"] and ctrl_res["sha256"]:
                evidence_merkle_leaves.append((f"annex_iv:{spec.section_id}:{ctrl_id}", ctrl_res["sha256"]))
        if not sec_res["passed"]:
            blockers.append(f"ANNEX_IV_SECTION_AUDIT_FAILED:{spec.section_id}:{sec_res['status']}")
        all_gaps.extend(sec_res["gaps"])

    all_gaps.sort(key=lambda g: (g["section_id"], g["control_id"], g["code"]))
    sections_passed_cnt = sum(1 for s in sections_out.values() if s["passed"])
    controls_verified_cnt = sum(int(s["controls_verified_cnt"]) for s in sections_out.values())
    completeness_score = round(sum(float(s["earned_points"]) for s in sections_out.values()), 2)
    gap_score = round(100.0 - completeness_score, 2)
    all_sections_pass = (
        isinstance(annex_iv, Mapping)
        and sections_passed_cnt == len(ANNEX_IV_SECTION_SPECS)
        and controls_verified_cnt == ANNEX_IV_TOTAL_CONTROLS
        and len(all_gaps) == 0
        and completeness_score == 100.0
    )

    if all_sections_pass:
        readiness_grade = "SEAL_READY"
    elif completeness_score >= 60.0:
        readiness_grade = "NONCOMPLIANT_GAPS"
    else:
        readiness_grade = "CRITICAL_DEFICIENCY"

    report_body: dict[str, Any] = {
        "schema": ANNEX_IV_AUDIT_SCHEMA,
        "regulation": "Regulation (EU) 2024/1689 (EU AI Act) Annex IV",
        "all_sections_pass": all_sections_pass,
        "readiness_grade": readiness_grade,
        "sections_passed_cnt": sections_passed_cnt,
        "sections_required_cnt": len(ANNEX_IV_SECTION_SPECS),
        "controls_verified_cnt": controls_verified_cnt,
        "controls_required_cnt": ANNEX_IV_TOTAL_CONTROLS,
        "completeness_score": completeness_score,
        "gap_score": gap_score,
        "gap_cnt": len(all_gaps),
        "annex_iv_merkle_root": merkle_root_hex(section_merkle_leaves),
        "annex_iv_evidence_merkle_root": merkle_root_hex(evidence_merkle_leaves),
        "sections": sections_out,
        "gaps": all_gaps,
        "blockers": blockers,
        "warnings": warnings,
    }
    report_body["report_sha256"] = sha256_hex(canonical_json(report_body))
    return report_body


def compute_audit_report_sha256(audit_report: Mapping[str, Any]) -> str:
    """Recompute the canonical SHA-256 digest of an Annex IV audit report (excluding report_sha256)."""
    body = {k: v for k, v in audit_report.items() if k != "report_sha256"}
    return sha256_hex(canonical_json(body))


def build_sealed_report(
    *,
    evaluation: Mapping[str, Any],
    certificate: Mapping[str, Any],
) -> dict[str, Any]:
    """Assemble a tamper-evident sealed compliance report binding audit report, DoC, and dual-key cert."""
    audit = evaluation["annex_iv_audit"]
    eu_doc = evaluation["eu_doc_annex_v"]
    payload = evaluation["payload"]
    seal_body = {
        "schema": REPORT_SEAL_SCHEMA,
        "subject": evaluation["subject"],
        "annex_iv_audit_sha256": audit["report_sha256"],
        "annex_iv_merkle_root": payload["annex_iv_merkle_root"],
        "annex_iv_evidence_merkle_root": payload["annex_iv_evidence_merkle_root"],
        "eu_doc_annex_v_sha256": payload["annex_v_doc_sha256"],
        "certificate_payload_sha256": certificate["payload_sha256"],
        "primary_envelope_sha256": certificate["primary"]["envelope_sha256"],
        "counterparty_envelope_sha256": certificate["counterparty"]["envelope_sha256"],
        "rfc3161_tsq_sha256": certificate["rfc3161_tsa"]["tsq_sha256"],
    }
    seal = {
        **seal_body,
        "seal_sha256": sha256_hex(canonical_json(seal_body)),
    }
    return {
        "schema": REPORT_SEAL_SCHEMA,
        "verdict": evaluation["verdict"],
        "ai_act_pass": True,
        "subject": evaluation["subject"],
        "annex_iv_audit": audit,
        "eu_doc_annex_v": eu_doc,
        "certificate": certificate,
        "seal": seal,
    }


def verify_annex_iv_audit_integrity(audit_report: Any) -> tuple[bool, str]:
    """Verify internal consistency, Merkle roots, score arithmetic, and report_sha256 of an audit report."""
    if not isinstance(audit_report, Mapping):
        return False, "annex_iv_audit_not_mapping"
    if audit_report.get("schema") != ANNEX_IV_AUDIT_SCHEMA:
        return False, "annex_iv_audit_unsupported_schema"

    stored_sha = audit_report.get("report_sha256")
    ok_sha, norm_sha, _ = validate_sha256_digest(stored_sha)
    if not ok_sha:
        return False, "annex_iv_audit_invalid_report_sha256"
    if compute_audit_report_sha256(audit_report) != norm_sha:
        return False, "annex_iv_audit_report_sha256_mismatch"

    sections = audit_report.get("sections")
    if not isinstance(sections, Mapping):
        return False, "annex_iv_audit_sections_not_mapping"
    if tuple(sections.keys()) != ANNEX_IV_REQUIRED_SECTIONS and set(sections.keys()) != set(ANNEX_IV_REQUIRED_SECTIONS):
        return False, "annex_iv_audit_sections_keys_mismatch"

    sec_leaves: list[tuple[str, str]] = []
    ev_leaves: list[tuple[str, str]] = []
    passed_secs = 0
    verified_ctrls = 0
    total_earned = 0.0

    for spec in ANNEX_IV_SECTION_SPECS:
        sec = sections.get(spec.section_id)
        if not isinstance(sec, Mapping):
            return False, f"annex_iv_audit_section_not_mapping:{spec.section_id}"
        if sec.get("weight") != spec.weight:
            return False, f"annex_iv_audit_weight_tampered:{spec.section_id}"
        earned = sec.get("earned_points")
        if isinstance(earned, bool) or not isinstance(earned, (int, float)) or not math.isfinite(float(earned)):
            return False, f"annex_iv_audit_invalid_earned_points:{spec.section_id}"
        total_earned += float(earned)

        if sec.get("passed") is True:
            passed_secs += 1
            sec_sha = str(sec.get("section_sha256") or "").lower()
            ok_s, _, _ = validate_sha256_digest(sec_sha)
            if not ok_s:
                return False, f"annex_iv_audit_invalid_section_sha256:{spec.section_id}"
            if sec.get("status") != "PASS" or float(earned) != float(spec.weight) or sec.get("gap_points") != 0.0:
                return False, f"annex_iv_audit_section_pass_state_inconsistent:{spec.section_id}"
            sec_gaps = sec.get("gaps")
            if not isinstance(sec_gaps, list) or len(sec_gaps) != 0:
                return False, f"annex_iv_audit_section_pass_has_gaps:{spec.section_id}"
            sec_leaves.append((f"annex_iv:{spec.section_id}", sec_sha))

        ctrls = sec.get("controls")
        if not isinstance(ctrls, Mapping):
            return False, f"annex_iv_audit_controls_not_mapping:{spec.section_id}"
        sec_ev_leaves: list[tuple[str, str]] = []
        sec_ctrl_cnt = 0
        for ctrl_spec in spec.required_controls:
            c_obj = ctrls.get(ctrl_spec.control_id)
            if not isinstance(c_obj, Mapping):
                return False, f"annex_iv_audit_control_missing:{spec.section_id}:{ctrl_spec.control_id}"
            if c_obj.get("passed") is True:
                c_sha = str(c_obj.get("sha256") or "").lower()
                ok_c, _, _ = validate_sha256_digest(c_sha)
                if not ok_c:
                    return False, f"annex_iv_audit_invalid_control_sha256:{spec.section_id}:{ctrl_spec.control_id}"
                sec_ctrl_cnt += 1
                sec_ev_leaves.append((f"{spec.section_id}:{ctrl_spec.control_id}", c_sha))
                ev_leaves.append((f"annex_iv:{spec.section_id}:{ctrl_spec.control_id}", c_sha))
        if sec.get("controls_verified_cnt") != sec_ctrl_cnt:
            return False, f"annex_iv_audit_control_count_tampered:{spec.section_id}"
        if sec.get("evidence_merkle_root") != merkle_root_hex(sec_ev_leaves):
            return False, f"annex_iv_audit_section_evidence_merkle_mismatch:{spec.section_id}"
        verified_ctrls += sec_ctrl_cnt

    if audit_report.get("sections_required_cnt") != len(ANNEX_IV_SECTION_SPECS):
        return False, "annex_iv_audit_sections_required_cnt_mismatch"
    if audit_report.get("controls_required_cnt") != ANNEX_IV_TOTAL_CONTROLS:
        return False, "annex_iv_audit_controls_required_cnt_mismatch"
    if audit_report.get("sections_passed_cnt") != passed_secs:
        return False, "annex_iv_audit_sections_passed_cnt_mismatch"
    if audit_report.get("controls_verified_cnt") != verified_ctrls:
        return False, "annex_iv_audit_controls_verified_cnt_mismatch"
    expected_completeness = round(total_earned, 2)
    if audit_report.get("completeness_score") != expected_completeness:
        return False, "annex_iv_audit_completeness_score_mismatch"
    if audit_report.get("gap_score") != round(100.0 - expected_completeness, 2):
        return False, "annex_iv_audit_gap_score_mismatch"
    gaps = audit_report.get("gaps")
    if not isinstance(gaps, list):
        return False, "annex_iv_audit_gaps_not_list"
    if audit_report.get("gap_cnt") != len(gaps):
        return False, "annex_iv_audit_gap_cnt_mismatch"
    expected_all_pass = (
        passed_secs == len(ANNEX_IV_SECTION_SPECS)
        and verified_ctrls == ANNEX_IV_TOTAL_CONTROLS
        and len(gaps) == 0
        and expected_completeness == 100.0
    )
    if audit_report.get("all_sections_pass") is not expected_all_pass:
        return False, "annex_iv_audit_all_sections_pass_mismatch"
    if audit_report.get("annex_iv_merkle_root") != merkle_root_hex(sec_leaves):
        return False, "annex_iv_audit_merkle_root_mismatch"
    if audit_report.get("annex_iv_evidence_merkle_root") != merkle_root_hex(ev_leaves):
        return False, "annex_iv_audit_evidence_merkle_root_mismatch"
    return True, "VERIFIED_ANNEX_IV_AUDIT"


def build_sample_annex_iv_sections(version_tag: str = "v3.2.1") -> dict[str, dict[str, Any]]:
    """Build deterministic, fully-evidenced Annex IV sections for all 9 sections & 23 controls."""
    sections: dict[str, dict[str, Any]] = {}
    for spec in ANNEX_IV_SECTION_SPECS:
        evidence: dict[str, dict[str, Any]] = {}
        for ctrl in spec.required_controls:
            seed = f"annex_iv:{spec.section_id}:{ctrl.control_id}:{version_tag}".encode("utf-8")
            evidence[ctrl.control_id] = {
                "summary": f"{ctrl.annex_clause} verified {ctrl.control_id.replace('_', ' ')} evidence ({version_tag})",
                "sha256": sha256_hex(seed),
                "uri": f"dossier/annex_iv/{spec.section_id}/{ctrl.control_id}.pdf",
            }
        sections[spec.section_id] = {
            "summary": f"Verified {spec.section_id} ({spec.annex_clause}) technical dossier {version_tag}",
            "sha256": sha256_hex(f"annex_iv:{spec.section_id}:{version_tag}".encode("utf-8")),
            "evidence": evidence,
        }
    return sections
