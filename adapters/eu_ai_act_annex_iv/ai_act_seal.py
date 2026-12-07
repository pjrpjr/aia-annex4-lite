"""Adapter #14 (Gen-8): EU AI Act (EU) 2024/1689 Annex IV Technical Docs & Art. 12 Log Sealer.

Zero external Python dependencies: Python 3 stdlib + OpenSSL Ed25519 / RFC 3161 TSA.
Covers:
  - Article 5 prohibited AI practice hard blocker (up to EUR 35M or 7% turnover)
  - Deterministic Annex IV technical documentation auditors across all 9 mandatory
    sections (23 required statutory controls) with exact completeness & gap scoring
  - Missing-evidence, placeholder-digest, duplicate-digest, and inline/file hash
    fail-closed checks
  - Article 12 automatic event log SHA-256 hash-chain & monotonic timestamp verifier
  - Article 19(1) >= 6 months (180 days) automatic log retention check
  - Article 14 human oversight & Article 15 accuracy/robustness/cybersecurity gate
  - Annex V EU Declaration of Conformity + Provider QMS & Conformity Assessor
    bilateral dual-key Ed25519 + RFC 3161 tamper-evident report seal.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

from sovereign_core.attest import canonical_json, sha256_hex, utc_now_iso
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

from .annex_iv_auditor import (
    ANNEX_IV_AUDIT_SCHEMA,
    ANNEX_IV_REQUIRED_SECTIONS,
    ANNEX_IV_SECTION_SPECS,
    ANNEX_IV_SPEC_MAP,
    ANNEX_IV_TOTAL_CONTROLS,
    ART5_PROHIBITED_PRACTICES,
    MIN_ART12_LOG_RETENTION_DAYS,
    REPORT_SEAL_SCHEMA,
    SECTION_AUDITORS,
    audit_annex_iv_documentation,
    build_sample_annex_iv_sections,
    build_sealed_report,
    is_strict_true,
    parse_capability_flags,
    parse_strict_int,
    parse_strict_unit_float,
    validate_sha256_digest,
    verify_annex_iv_audit_integrity,
)

ADAPTER_NAME = "eu_ai_act_annex_iv"
SCHEMA_VERSION = "eu.ai_act.2024_1689.annex_iv_art12.v1"
PRIMARY_ROLE = "ai_provider_qms_officer"
COUNTERPARTY_ROLE = "independent_conformity_assessor"

HIGH_RISK_FINE_CAP_EUR = 15_000_000
HIGH_RISK_TURNOVER_PCT = 3.0
ART5_FINE_CAP_EUR = 35_000_000
ART5_TURNOVER_PCT = 7.0


def _parse_iso(ts: str) -> datetime | None:
    s = str(ts or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _hash_log_entry(entry: Mapping[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_sha256"}
    return sha256_hex(canonical_json(body))


def verify_art12_log_chain(logs: Any) -> dict[str, Any]:
    """Verify Article 12 tamper-evident SHA-256 hash chain & monotonic timestamps."""
    errors: list[str] = []
    if logs is None:
        return {"valid": False, "count": 0, "head_sha256": "", "errors": ["EMPTY_ART12_LOG_CHAIN"]}
    if not isinstance(logs, (list, tuple)):
        return {"valid": False, "count": 0, "head_sha256": "", "errors": ["ART12_LOGS_NOT_SEQUENCE"]}
    if not logs:
        return {"valid": False, "count": 0, "head_sha256": "", "errors": ["EMPTY_ART12_LOG_CHAIN"]}

    prev_hash = "0" * 64
    prev_dt: datetime | None = None
    seen_event_ids: set[str] = set()
    required_fields = ("event_id", "timestamp_utc", "model_version_sha256", "input_ref_sha256", "decision_outcome")
    hash_fields = ("model_version_sha256", "input_ref_sha256")

    for idx, entry in enumerate(logs):
        if not isinstance(entry, Mapping):
            errors.append(f"LOG_{idx}_NOT_OBJECT")
            continue
        for rf in required_fields:
            raw_val = entry.get(rf)
            if not isinstance(raw_val, str) or not raw_val.strip():
                errors.append(f"LOG_{idx}_MISSING_{rf}")
        event_id = str(entry.get("event_id") or "").strip()
        if event_id:
            if event_id in seen_event_ids:
                errors.append(f"LOG_{idx}_DUPLICATE_event_id")
            seen_event_ids.add(event_id)
        for hf in hash_fields:
            raw_h = entry.get(hf)
            if isinstance(raw_h, str) and raw_h.strip():
                ok_h, _, _ = validate_sha256_digest(raw_h)
                if not ok_h:
                    errors.append(f"LOG_{idx}_INVALID_{hf}")
        if str(entry.get("prev_hash") or "").lower() != prev_hash:
            errors.append(f"LOG_{idx}_PREV_HASH_BROKEN")
        expected_sha = _hash_log_entry(entry)
        claimed_sha = str(entry.get("entry_sha256") or "").lower()
        if claimed_sha != expected_sha:
            errors.append(f"LOG_{idx}_ENTRY_SHA256_TAMPERED")
        cur_dt = _parse_iso(str(entry.get("timestamp_utc") or ""))
        if cur_dt is None:
            errors.append(f"LOG_{idx}_INVALID_TIMESTAMP")
        elif prev_dt is not None and cur_dt < prev_dt:
            errors.append(f"LOG_{idx}_NON_MONOTONIC_TIMESTAMP")
        else:
            prev_dt = cur_dt
        prev_hash = expected_sha

    return {
        "valid": len(errors) == 0,
        "count": len(logs),
        "head_sha256": prev_hash,
        "errors": errors,
    }


def build_ai_act_doc_annex_v(
    package: Mapping[str, Any],
    *,
    payload: Mapping[str, Any],
    generated_at_utc: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Build Regulation (EU) 2024/1689 Annex V EU Declaration of Conformity."""
    pkg = package if isinstance(package, Mapping) else {}
    tech_evidence: dict[str, Any] = {
        "high_risk_category": payload["high_risk_category"],
        "annex_iv_merkle_root": payload["annex_iv_merkle_root"],
        "art12_log_chain_head_sha256": payload["art12_log_chain_head_sha256"],
        "art12_log_retention_days": payload["art12_log_retention_days"],
    }
    if "annex_iv_evidence_merkle_root" in payload:
        tech_evidence["annex_iv_evidence_merkle_root"] = payload["annex_iv_evidence_merkle_root"]
    if "annex_iv_audit_report_sha256" in payload:
        tech_evidence["annex_iv_audit_report_sha256"] = payload["annex_iv_audit_report_sha256"]

    doc = {
        "schema": "eu.ai_act.2024_1689.annex_v.doc.v1",
        "regulation": "Regulation (EU) 2024/1689 (EU AI Act) Article 47 & Annex V",
        "generated_at_utc": generated_at_utc or utc_now_iso(),
        "annex_v_fields": {
            "ai_system_name_and_type": str(pkg.get("system_name") or "").strip(),
            "system_version": str(pkg.get("system_version") or "").strip(),
            "provider_name_and_address": str(pkg.get("provider_name_and_address") or "").strip(),
            "sole_responsibility_statement": "This EU Declaration of Conformity is issued under the sole responsibility of the provider.",
            "conformity_statement": "The high-risk AI system complies with Regulation (EU) 2024/1689 Chapter III Section 2 (Articles 8-15) and GDPR/EU data protection law.",
            "harmonised_standards_referenced": str(pkg.get("harmonised_standards") or "").strip(),
            "notified_body_reference": str(pkg.get("notified_body_reference") or "Annex VI Internal Control (Module A)").strip(),
            "signatory_identity": str(pkg.get("signatory_identity") or "").strip(),
        },
        "technical_evidence": tech_evidence,
    }
    required = (
        "ai_system_name_and_type",
        "system_version",
        "provider_name_and_address",
        "harmonised_standards_referenced",
        "signatory_identity",
    )
    missing = [k for k in required if not doc["annex_v_fields"].get(k)]
    return doc, missing


def evaluate_ai_act_package(
    package: Mapping[str, Any],
    *,
    evidence_root: Path | None = None,
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate EU AI Act High-Risk Annex IV + Art. 12 logging package (fail-closed)."""
    blockers: list[str] = []
    warnings: list[str] = []

    if not isinstance(package, Mapping):
        empty_audit = audit_annex_iv_documentation({})
        pre_payload = {
            "schema_version": SCHEMA_VERSION,
            "regulation": "Regulation (EU) 2024/1689 (EU AI Act)",
            "system_id": "UNSPECIFIED",
            "system_version": "",
            "high_risk_category": "UNSPECIFIED",
            "art5_prohibited_hits_cnt": 0,
            "annex_iv_sections_verified_cnt": 0,
            "annex_iv_sections_required_cnt": len(ANNEX_IV_REQUIRED_SECTIONS),
            "annex_iv_controls_verified_cnt": 0,
            "annex_iv_controls_required_cnt": ANNEX_IV_TOTAL_CONTROLS,
            "annex_iv_completeness_score": 0.0,
            "annex_iv_gap_score": 100.0,
            "annex_iv_gap_cnt": empty_audit["gap_cnt"],
            "annex_iv_merkle_root": empty_audit["annex_iv_merkle_root"],
            "annex_iv_evidence_merkle_root": empty_audit["annex_iv_evidence_merkle_root"],
            "annex_iv_audit_report_sha256": empty_audit["report_sha256"],
            "art12_log_entries_verified": 0,
            "art12_log_chain_valid": False,
            "art12_log_chain_head_sha256": "",
            "art12_log_retention_days": 0,
            "art15_accuracy_score": 0.0,
            "max_fine_exposure_eur": HIGH_RISK_FINE_CAP_EUR,
            "retention_years": 10,
        }
        eu_doc, _ = build_ai_act_doc_annex_v({}, payload=pre_payload, generated_at_utc=generated_at_utc)
        payload = {
            **pre_payload,
            "annex_v_doc_sha256": sha256_hex(canonical_json(eu_doc)),
            "ai_act_pass": False,
        }
        return {
            "adapter": ADAPTER_NAME,
            "subject": "aisys:UNSPECIFIED|ver:|cat:UNSPECIFIED",
            "ai_act_pass": False,
            "verdict": "BLOCK_EU_AI_ACT_NONCOMPLIANT",
            "exit_code": 2,
            "blockers": ["PACKAGE_NOT_MAPPING"],
            "warnings": [],
            "completeness_score": 0.0,
            "gap_score": 100.0,
            "gaps": empty_audit["gaps"],
            "annex_iv_audit": empty_audit,
            "eu_doc_annex_v": eu_doc,
            "payload": payload,
        }

    raw_sys_id = package.get("system_id")
    if isinstance(raw_sys_id, str) and raw_sys_id.strip():
        system_id = raw_sys_id.strip()
    else:
        system_id = "UNSPECIFIED"
        blockers.append("MISSING_SYSTEM_ID")

    system_version = str(package.get("system_version") or "").strip() if isinstance(package.get("system_version"), str) else ""
    raw_hrc = package.get("high_risk_category")
    if isinstance(raw_hrc, str) and raw_hrc.strip():
        high_risk_cat = raw_hrc.strip().upper()
    else:
        high_risk_cat = "UNSPECIFIED"
        blockers.append("MISSING_HIGH_RISK_CATEGORY")

    # 1. Article 5 Prohibited AI Practice Hard Gate (EUR 35M / 7%) — fail-closed on malformed flags
    declared_caps, cap_err = parse_capability_flags(package.get("capability_flags"))
    prohibited_hits: list[str] = []
    if cap_err is not None:
        blockers.append(cap_err)
    elif declared_caps is not None:
        prohibited_hits = sorted(declared_caps & ART5_PROHIBITED_PRACTICES)
        for hit in prohibited_hits:
            blockers.append(f"ART5_PROHIBITED_AI_PRACTICE:{hit}:MAX_FINE_EUR_35M_OR_7PCT")

    # 2. Article 12 automatic event log chain & Article 19 retention >= 180 days
    log_check = verify_art12_log_chain(package.get("art12_event_logs"))
    if not log_check["valid"]:
        for err in log_check["errors"]:
            blockers.append(f"ART12_LOG_CHAIN_FAILED:{err}")

    parsed_retention = parse_strict_int(package.get("art12_log_retention_days"))
    if parsed_retention is None:
        retention_days = 0
        blockers.append("ART19_LOG_RETENTION_INVALID_OR_MISSING")
    else:
        retention_days = parsed_retention
        if retention_days < MIN_ART12_LOG_RETENTION_DAYS:
            blockers.append(f"ART19_LOG_RETENTION_TOO_SHORT:{retention_days}d<180d")

    # 3. Deterministic Annex IV Technical Documentation Audit (all 9 sections + 23 controls + gap scoring)
    annex_iv_audit = audit_annex_iv_documentation(
        package,
        log_check=log_check,
        evidence_root=evidence_root,
    )
    for b in annex_iv_audit["blockers"]:
        if b not in blockers:
            blockers.append(b)
    warnings.extend(annex_iv_audit["warnings"])
    if not annex_iv_audit["all_sections_pass"] and not any(b.startswith("ANNEX_IV_") for b in blockers):
        blockers.append("ANNEX_IV_AUDIT_INCOMPLETE")

    # 4. Article 14 Human Oversight & Article 15 Accuracy/Robustness/Cybersecurity (strict types, fail-closed)
    oversight = package.get("art14_human_oversight")
    if not isinstance(oversight, Mapping):
        blockers.append("ART14_HUMAN_OVERSIGHT_NOT_MAPPING")
    elif not is_strict_true(oversight.get("stop_button_verified")) or not is_strict_true(oversight.get("human_override_enabled")):
        blockers.append("ART14_HUMAN_OVERSIGHT_CONTROLS_INCOMPLETE")

    metrics = package.get("art15_metrics")
    acc = 0.0
    if not isinstance(metrics, Mapping):
        blockers.append("ART15_METRICS_NOT_MAPPING")
    else:
        parsed_acc = parse_strict_unit_float(metrics.get("accuracy_score"))
        parsed_min_acc = parse_strict_unit_float(metrics.get("min_required_accuracy", 0.90))
        if parsed_acc is None:
            blockers.append("ART15_INVALID_ACCURACY_SCORE")
        else:
            acc = parsed_acc
        if parsed_min_acc is None or parsed_min_acc <= 0.0:
            blockers.append("ART15_INVALID_MIN_REQUIRED_ACCURACY")
        elif parsed_acc is not None and parsed_acc < parsed_min_acc:
            blockers.append(f"ART15_ACCURACY_BELOW_THRESHOLD:{parsed_acc:.4f}<{parsed_min_acc:.4f}")
        if not is_strict_true(metrics.get("adversarial_robustness_tested")):
            blockers.append("ART15_MISSING_ADVERSARIAL_ROBUSTNESS_TEST")
        if not is_strict_true(metrics.get("cybersecurity_resilience_tested")):
            blockers.append("ART15_MISSING_CYBERSECURITY_RESILIENCE_TEST")

    pre_payload = {
        "schema_version": SCHEMA_VERSION,
        "regulation": "Regulation (EU) 2024/1689 (EU AI Act)",
        "system_id": system_id,
        "system_version": system_version,
        "high_risk_category": high_risk_cat,
        "art5_prohibited_hits_cnt": len(prohibited_hits),
        "annex_iv_sections_verified_cnt": annex_iv_audit["sections_passed_cnt"],
        "annex_iv_sections_required_cnt": annex_iv_audit["sections_required_cnt"],
        "annex_iv_controls_verified_cnt": annex_iv_audit["controls_verified_cnt"],
        "annex_iv_controls_required_cnt": annex_iv_audit["controls_required_cnt"],
        "annex_iv_completeness_score": annex_iv_audit["completeness_score"],
        "annex_iv_gap_score": annex_iv_audit["gap_score"],
        "annex_iv_gap_cnt": annex_iv_audit["gap_cnt"],
        "annex_iv_merkle_root": annex_iv_audit["annex_iv_merkle_root"],
        "annex_iv_evidence_merkle_root": annex_iv_audit["annex_iv_evidence_merkle_root"],
        "annex_iv_audit_report_sha256": annex_iv_audit["report_sha256"],
        "art12_log_entries_verified": log_check["count"] if log_check["valid"] else 0,
        "art12_log_chain_valid": log_check["valid"],
        "art12_log_chain_head_sha256": log_check["head_sha256"],
        "art12_log_retention_days": retention_days,
        "art15_accuracy_score": round(acc, 4),
        "max_fine_exposure_eur": ART5_FINE_CAP_EUR if prohibited_hits else HIGH_RISK_FINE_CAP_EUR,
        "retention_years": 10,
    }
    eu_doc, missing_doc_fields = build_ai_act_doc_annex_v(
        package,
        payload=pre_payload,
        generated_at_utc=generated_at_utc,
    )
    for mf in missing_doc_fields:
        blockers.append(f"ANNEX_V_DOC_MISSING_FIELD:{mf}")

    ai_act_pass = (
        len(blockers) == 0
        and annex_iv_audit["all_sections_pass"] is True
        and annex_iv_audit["gap_cnt"] == 0
        and annex_iv_audit["completeness_score"] == 100.0
    )
    payload = {
        **pre_payload,
        "annex_v_doc_sha256": sha256_hex(canonical_json(eu_doc)),
        "ai_act_pass": ai_act_pass,
    }

    return {
        "adapter": ADAPTER_NAME,
        "subject": f"aisys:{system_id}|ver:{system_version}|cat:{high_risk_cat}",
        "ai_act_pass": ai_act_pass,
        "verdict": "PASS_EU_AI_ACT_ANNEX_IV_SEALED" if ai_act_pass else "BLOCK_EU_AI_ACT_NONCOMPLIANT",
        "exit_code": 0 if ai_act_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "completeness_score": annex_iv_audit["completeness_score"],
        "gap_score": annex_iv_audit["gap_score"],
        "gaps": annex_iv_audit["gaps"],
        "annex_iv_audit": annex_iv_audit,
        "eu_doc_annex_v": eu_doc,
        "payload": payload,
    }


def seal_ai_act_attestation(
    package: Mapping[str, Any],
    *,
    provider_key_dir: Path = DEFAULT_KEY_DIR / "ai_act_provider",
    assessor_key_dir: Path = DEFAULT_KEY_DIR / "ai_act_assessor",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
    evidence_root: Path | None = None,
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Evaluate EU AI Act Annex IV + Art. 12 package and bilaterally dual-sign on strict PASS."""
    ev = evaluate_ai_act_package(
        package,
        evidence_root=evidence_root,
        generated_at_utc=generated_at_utc,
    )
    cert: dict[str, Any] | None = None
    sealed_report: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None

    if ev["ai_act_pass"]:
        cert = cosign_attestation(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=provider_key_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=assessor_key_dir,
            nonce=nonce or f"AIA-{ev['payload']['system_id']}-{ev['payload']['system_version']}",
            deterministic_tsq=deterministic_tsq,
        )
        sealed_report = build_sealed_report(evaluation=ev, certificate=cert)
        if ledger_path is not None:
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "cert_id": cert["cert_id"],
                    "subject": ev["subject"],
                    "annex_iv_merkle_root": ev["payload"]["annex_iv_merkle_root"],
                    "annex_iv_evidence_merkle_root": ev["payload"]["annex_iv_evidence_merkle_root"],
                    "annex_iv_audit_report_sha256": ev["payload"]["annex_iv_audit_report_sha256"],
                    "seal_sha256": sealed_report["seal"]["seal_sha256"],
                    "payload_sha256": cert["payload_sha256"],
                },
                ledger_path=ledger_path,
            )

    p = ev["payload"]
    seal_sha = sealed_report["seal"]["seal_sha256"] if sealed_report else "UNSEALED-FAIL-CLOSED"
    gap_lines = [
        f"- [{g['severity']}] {g['annex_clause']} ({g['section_id']}.{g['control_id']}): {g['code']} — {g['detail']}"
        for g in ev["gaps"]
    ]
    md, html_doc = render_cosigned_dossier(
        cert,
        title="EU AI Act (EU) 2024/1689 High-Risk Annex IV & Art. 12 Seal",
        subject=ev["subject"],
        headline_metrics=[
            ("Verdict", ev["verdict"]),
            ("Annex IV", f"{p['annex_iv_sections_verified_cnt']}/9 ({p['annex_iv_controls_verified_cnt']}/{p['annex_iv_controls_required_cnt']} controls)"),
            ("Completeness", f"{p['annex_iv_completeness_score']:.2f}% (Gap {p['annex_iv_gap_score']:.2f})"),
            ("Art. 12 Logs", f"{p['art12_log_entries_verified']} chained"),
            ("Accuracy", f"{p['art15_accuracy_score']*100:.2f}%"),
            ("Fine Shield", f"EUR {p['max_fine_exposure_eur']:,}"),
        ],
        sections=[
            (
                "Cryptographic Bindings",
                f"- Annex IV Section Merkle Root: `{p['annex_iv_merkle_root']}`\n"
                f"- Annex IV Evidence Merkle Root: `{p['annex_iv_evidence_merkle_root']}`\n"
                f"- Annex IV Audit Report SHA-256: `{p['annex_iv_audit_report_sha256']}`\n"
                f"- Tamper-Evident Report Seal SHA-256: `{seal_sha}`\n"
                f"- Art. 12 Log Chain Head: `{p['art12_log_chain_head_sha256']}`\n"
                f"- Annex V EU DoC SHA-256: `{p['annex_v_doc_sha256']}`",
            ),
            (
                "Annex IV Gaps",
                "\n".join(gap_lines)
                if gap_lines
                else "None — 9/9 Annex IV sections and 23/23 statutory evidence controls verified (100.00% completeness).",
            ),
            (
                "Blockers",
                "\n".join(f"- BLOCKER: `{b}`" for b in ev["blockers"])
                if ev["blockers"]
                else "None — High-Risk AI system passes Art. 5, Annex IV, Art. 12, Art. 14 & Art. 15.",
            ),
        ],
        badge_text="EU AI ACT (EU) 2024/1689 · ANNEX IV + ART. 12 DUAL-KEY ED25519",
        status_tone="ok" if ev["ai_act_pass"] else "fail",
    )
    return {
        "ai_act_pass": ev["ai_act_pass"],
        "verdict": ev["verdict"],
        "exit_code": ev["exit_code"],
        "evaluation": ev,
        "annex_iv_audit": ev["annex_iv_audit"],
        "eu_doc_annex_v": ev["eu_doc_annex_v"],
        "certificate": cert,
        "sealed_report": sealed_report,
        "ledger_record": ledger_record,
        "dossier_md": md,
        "dossier_html": html_doc,
    }


def verify_ai_act_bundle(cert: Mapping[str, Any], *, ca_file: Path | None = None) -> tuple[bool, str]:
    """Verify bilateral Provider QMS + Conformity Assessor Ed25519 + RFC 3161 bundle (fail-closed)."""
    if not isinstance(cert, Mapping):
        return False, "certificate_not_mapping"
    if cert.get("adapter") != ADAPTER_NAME:
        return False, "unexpected_adapter"

    ok, reason = verify_cosigned_attestation(
        dict(cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason

    payload = cert.get("payload")
    if not isinstance(payload, Mapping):
        return False, "invalid_ai_act_payload_state"
    if payload.get("schema_version") != SCHEMA_VERSION or payload.get("ai_act_pass") is not True:
        return False, "invalid_ai_act_payload_state"
    if parse_strict_int(payload.get("art5_prohibited_hits_cnt")) != 0:
        return False, "art5_prohibited_hits_nonzero"
    if (
        parse_strict_int(payload.get("annex_iv_sections_verified_cnt")) != len(ANNEX_IV_REQUIRED_SECTIONS)
        or parse_strict_int(payload.get("annex_iv_sections_required_cnt")) != len(ANNEX_IV_REQUIRED_SECTIONS)
    ):
        return False, "annex_iv_sections_incomplete"
    if payload.get("art12_log_chain_valid") is not True:
        return False, "art12_log_chain_invalid"
    log_cnt = parse_strict_int(payload.get("art12_log_entries_verified"))
    if log_cnt is None or log_cnt < 1:
        return False, "art12_log_entries_insufficient"
    ret_days = parse_strict_int(payload.get("art12_log_retention_days"))
    if ret_days is None or ret_days < MIN_ART12_LOG_RETENTION_DAYS:
        return False, "art19_retention_insufficient"

    for digest_key in ("annex_iv_merkle_root", "art12_log_chain_head_sha256", "annex_v_doc_sha256"):
        d_ok, _, _ = validate_sha256_digest(payload.get(digest_key))
        if not d_ok:
            return False, f"invalid_payload_digest:{digest_key}"

    if "annex_iv_audit_report_sha256" in payload:
        if payload.get("annex_iv_completeness_score") != 100.0:
            return False, "annex_iv_completeness_below_100"
        if payload.get("annex_iv_gap_score") != 0.0 or parse_strict_int(payload.get("annex_iv_gap_cnt")) != 0:
            return False, "annex_iv_gaps_nonzero"
        if (
            parse_strict_int(payload.get("annex_iv_controls_verified_cnt")) != ANNEX_IV_TOTAL_CONTROLS
            or parse_strict_int(payload.get("annex_iv_controls_required_cnt")) != ANNEX_IV_TOTAL_CONTROLS
        ):
            return False, "annex_iv_controls_incomplete"
        for audit_digest_key in ("annex_iv_audit_report_sha256", "annex_iv_evidence_merkle_root"):
            ad_ok, _, _ = validate_sha256_digest(payload.get(audit_digest_key))
            if not ad_ok:
                return False, f"invalid_payload_digest:{audit_digest_key}"

    return True, reason


def verify_sealed_ai_act_report(
    sealed_report: Any,
    *,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    """Offline verify a tamper-evident sealed report binding audit report, Annex V DoC, and bilateral cert."""
    if not isinstance(sealed_report, Mapping):
        return False, "sealed_report_not_mapping"
    if sealed_report.get("schema") != REPORT_SEAL_SCHEMA:
        return False, "sealed_report_unsupported_schema"
    if sealed_report.get("ai_act_pass") is not True or sealed_report.get("verdict") != "PASS_EU_AI_ACT_ANNEX_IV_SEALED":
        return False, "sealed_report_not_pass"

    cert = sealed_report.get("certificate")
    ok_cert, cert_reason = verify_ai_act_bundle(cert, ca_file=ca_file)
    if not ok_cert:
        return False, cert_reason
    assert isinstance(cert, Mapping)
    payload = cert["payload"]

    if sealed_report.get("subject") != cert.get("subject"):
        return False, "sealed_report_subject_mismatch"

    audit = sealed_report.get("annex_iv_audit")
    ok_audit, audit_reason = verify_annex_iv_audit_integrity(audit)
    if not ok_audit:
        return False, audit_reason
    assert isinstance(audit, Mapping)
    if audit.get("all_sections_pass") is not True or audit.get("completeness_score") != 100.0 or audit.get("gap_cnt") != 0:
        return False, "sealed_report_audit_not_complete"

    if audit["report_sha256"] != payload.get("annex_iv_audit_report_sha256"):
        return False, "annex_iv_audit_payload_binding_mismatch"
    if audit["annex_iv_merkle_root"] != payload.get("annex_iv_merkle_root"):
        return False, "annex_iv_merkle_root_binding_mismatch"
    if audit["annex_iv_evidence_merkle_root"] != payload.get("annex_iv_evidence_merkle_root"):
        return False, "annex_iv_evidence_merkle_root_binding_mismatch"
    if audit["sections_passed_cnt"] != payload.get("annex_iv_sections_verified_cnt"):
        return False, "annex_iv_sections_count_binding_mismatch"
    if audit["controls_verified_cnt"] != payload.get("annex_iv_controls_verified_cnt"):
        return False, "annex_iv_controls_count_binding_mismatch"

    eu_doc = sealed_report.get("eu_doc_annex_v")
    if not isinstance(eu_doc, Mapping):
        return False, "eu_doc_annex_v_not_mapping"
    recomputed_doc_sha = sha256_hex(canonical_json(eu_doc))
    if recomputed_doc_sha != payload.get("annex_v_doc_sha256"):
        return False, "eu_doc_annex_v_sha256_mismatch"

    tech_ev = eu_doc.get("technical_evidence")
    if not isinstance(tech_ev, Mapping):
        return False, "eu_doc_technical_evidence_missing"
    for field in (
        "high_risk_category",
        "annex_iv_merkle_root",
        "annex_iv_evidence_merkle_root",
        "annex_iv_audit_report_sha256",
        "art12_log_chain_head_sha256",
        "art12_log_retention_days",
    ):
        if tech_ev.get(field) != payload.get(field):
            return False, f"eu_doc_technical_evidence_mismatch:{field}"

    seal = sealed_report.get("seal")
    if not isinstance(seal, Mapping):
        return False, "report_seal_missing"
    expected_seal_body = {
        "schema": REPORT_SEAL_SCHEMA,
        "subject": cert["subject"],
        "annex_iv_audit_sha256": audit["report_sha256"],
        "annex_iv_merkle_root": payload["annex_iv_merkle_root"],
        "annex_iv_evidence_merkle_root": payload["annex_iv_evidence_merkle_root"],
        "eu_doc_annex_v_sha256": payload["annex_v_doc_sha256"],
        "certificate_payload_sha256": cert["payload_sha256"],
        "primary_envelope_sha256": cert["primary"]["envelope_sha256"],
        "counterparty_envelope_sha256": cert["counterparty"]["envelope_sha256"],
        "rfc3161_tsq_sha256": cert["rfc3161_tsa"]["tsq_sha256"],
    }
    if set(seal.keys()) != set(expected_seal_body.keys()) | {"seal_sha256"}:
        return False, "report_seal_unexpected_keys"
    for k, expected_val in expected_seal_body.items():
        if seal.get(k) != expected_val:
            return False, f"report_seal_field_mismatch:{k}"
    expected_seal_sha = sha256_hex(canonical_json(expected_seal_body))
    if seal.get("seal_sha256") != expected_seal_sha:
        return False, "report_seal_sha256_mismatch"

    return True, "VERIFIED_SEALED_AI_ACT_REPORT"


def build_sample_ai_act_package(*, fail_mode: str | None = None) -> dict[str, Any]:
    """Build realistic EU AI Act High-Risk credit/grid-dispatch AI compliance package."""
    model_sha = sha256_hex(b"eu-credit-risk-v3.2.1-onnx-weights")
    logs: list[dict[str, Any]] = []
    prev = "0" * 64
    for i, ts in enumerate(["2026-11-20T09:00:00Z", "2026-11-20T09:15:00Z", "2026-11-20T09:30:00Z"], start=1):
        entry = {
            "event_id": f"EVT-2026-{i:04d}",
            "timestamp_utc": ts,
            "model_version_sha256": model_sha,
            "input_ref_sha256": sha256_hex(f"synthetic-case-{i}".encode()),
            "decision_outcome": "APPROVED" if i != 2 else "HUMAN_ESCALATED",
            "human_oversight_actor": "RISK-OFFICER-DE-04",
            "prev_hash": prev,
        }
        entry["entry_sha256"] = _hash_log_entry(entry)
        prev = entry["entry_sha256"]
        logs.append(entry)

    sections = build_sample_annex_iv_sections(version_tag="v3.2.1")

    pkg: dict[str, Any] = {
        "system_id": "EU-CREDIT-GATE-321",
        "system_name": "EuroCredit High-Risk Underwriting Decision Engine",
        "system_version": "3.2.1-eu",
        "high_risk_category": "ANNEX_III_5B_CREDITWORTHINESS",
        "provider_name_and_address": "RheinFinanz AI GmbH, Taunusanlage 18, 60325 Frankfurt am Main, Germany",
        "harmonised_standards": "ISO/IEC 42001, ISO/IEC 23894, CEN-CENELEC JTC 21 prEN AI-RM",
        "signatory_identity": "Dr. Clara Lindner, Chief AI Compliance Officer, Frankfurt, 2026-12-06",
        "capability_flags": ["tabular_credit_scoring", "human_in_the_loop_override"],
        "art12_log_retention_days": 365,
        "annex_iv_sections": sections,
        "art12_event_logs": logs,
        "art14_human_oversight": {"stop_button_verified": True, "human_override_enabled": True},
        "art15_metrics": {
            "accuracy_score": 0.948,
            "min_required_accuracy": 0.90,
            "adversarial_robustness_tested": True,
            "cybersecurity_resilience_tested": True,
        },
        "art9_risk_register": [
            {
                "risk_id": "RSK-001",
                "hazard": "Demographic credit-scoring proxy drift",
                "mitigated": True,
                "residual_risk": "low",
            },
            {
                "risk_id": "RSK-002",
                "hazard": "Adversarial feature perturbation in loan application API",
                "mitigated": True,
                "residual_risk": "acceptable",
            },
        ],
        "lifecycle_changes": [
            {
                "version": "3.2.1-eu",
                "change_summary": "Calibrated subgroup parity threshold and hardened API input schema validation.",
            }
        ],
    }

    if fail_mode == "art5_prohibited":
        pkg["capability_flags"].append("social_scoring")
    elif fail_mode == "log_chain_tampered":
        pkg["art12_event_logs"][1]["decision_outcome"] = "SILENTLY_ALTERED"
    elif fail_mode == "missing_annex_iv":
        del pkg["annex_iv_sections"]["5_risk_management_art9"]
    elif fail_mode == "short_retention":
        pkg["art12_log_retention_days"] = 90
    elif fail_mode == "missing_evidence_control":
        del pkg["annex_iv_sections"]["2_design_and_development"]["evidence"]["training_validation_data_governance_art10"]
    elif fail_mode == "placeholder_digest":
        pkg["annex_iv_sections"]["4_performance_metrics"]["sha256"] = "0" * 64
    elif fail_mode == "duplicate_section_hash":
        pkg["annex_iv_sections"]["6_lifecycle_changes"]["sha256"] = pkg["annex_iv_sections"]["1_general_description"]["sha256"]
    elif fail_mode == "content_hash_mismatch":
        pkg["annex_iv_sections"]["1_general_description"]["evidence"]["intended_purpose_and_version"]["content"] = "Tampered specification body"
    elif fail_mode == "missing_oversight":
        pkg["art14_human_oversight"]["stop_button_verified"] = False
    elif fail_mode == "low_accuracy":
        pkg["art15_metrics"]["accuracy_score"] = 0.81
    elif fail_mode == "missing_standards":
        pkg["harmonised_standards"] = ""
    elif fail_mode is not None:
        raise ValueError(f"Unknown fail_mode: {fail_mode}")
    return pkg


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EU AI Act (EU) 2024/1689 Annex IV & Art. 12 Verifier and Sealer")
    parser.add_argument("--input", type=Path, help="Path to AI Act JSON package (omit for built-in demo)")
    parser.add_argument("--fail-mode", default=None, help="Built-in demo failure mode")
    parser.add_argument("--evidence-root", type=Path, default=None, help="Base directory for artifact_path files")
    parser.add_argument("--key-dir", type=Path, default=None, help="Base directory for Provider/Assessor Ed25519 keys")
    parser.add_argument("--ledger", type=Path, default=None, help="Optional hash-chained JSONL ledger path")
    parser.add_argument("--audit-only", action="store_true", help="Run deterministic Annex IV audit & gap scoring without signing")
    parser.add_argument("--out-report", type=Path, default=None, help="Write sealed report (on PASS) or audit JSON (on FAIL)")
    parser.add_argument("--out-dossier-md", type=Path, default=None, help="Write Markdown executive dossier")
    parser.add_argument("--out-dossier-html", type=Path, default=None, help="Write HTML executive dossier")
    parser.add_argument("--verify-report", type=Path, default=None, help="Offline verify a sealed report JSON file")
    parser.add_argument("--verify-bundle", type=Path, default=None, help="Offline verify a bilateral certificate JSON file")
    args = parser.parse_args(argv)

    if args.verify_report is not None:
        try:
            report_obj = json.loads(args.verify_report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(json.dumps({"verified": False, "reason": f"read_error:{exc}"}, indent=2))
            return 2
        ok, reason = verify_sealed_ai_act_report(report_obj)
        print(json.dumps({"verified": ok, "reason": reason}, indent=2))
        return 0 if ok else 2

    if args.verify_bundle is not None:
        try:
            cert_obj = json.loads(args.verify_bundle.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(json.dumps({"verified": False, "reason": f"read_error:{exc}"}, indent=2))
            return 2
        ok, reason = verify_ai_act_bundle(cert_obj)
        print(json.dumps({"verified": ok, "reason": reason}, indent=2))
        return 0 if ok else 2

    pkg = json.loads(args.input.read_text(encoding="utf-8")) if args.input else build_sample_ai_act_package(fail_mode=args.fail_mode)

    if args.audit_only:
        ev = evaluate_ai_act_package(pkg, evidence_root=args.evidence_root)
        out_obj = {
            "verdict": ev["verdict"],
            "ai_act_pass": ev["ai_act_pass"],
            "completeness_score": ev["completeness_score"],
            "gap_score": ev["gap_score"],
            "blockers": ev["blockers"],
            "annex_iv_audit": ev["annex_iv_audit"],
            "payload": ev["payload"],
        }
        if args.out_report is not None:
            args.out_report.parent.mkdir(parents=True, exist_ok=True)
            args.out_report.write_text(json.dumps(out_obj, indent=2, sort_keys=True), encoding="utf-8")
        print(json.dumps(out_obj, indent=2))
        return int(ev["exit_code"])

    key_base = args.key_dir if args.key_dir is not None else DEFAULT_KEY_DIR
    res = seal_ai_act_attestation(
        pkg,
        provider_key_dir=key_base / "ai_act_provider",
        assessor_key_dir=key_base / "ai_act_assessor",
        ledger_path=args.ledger,
        deterministic_tsq=True,
        evidence_root=args.evidence_root,
    )
    if args.out_report is not None:
        args.out_report.parent.mkdir(parents=True, exist_ok=True)
        artifact = res["sealed_report"] if res["sealed_report"] is not None else res["evaluation"]
        args.out_report.write_text(json.dumps(artifact, indent=2, sort_keys=True), encoding="utf-8")
    if args.out_dossier_md is not None:
        args.out_dossier_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_dossier_md.write_text(res["dossier_md"], encoding="utf-8")
    if args.out_dossier_html is not None:
        args.out_dossier_html.parent.mkdir(parents=True, exist_ok=True)
        args.out_dossier_html.write_text(res["dossier_html"], encoding="utf-8")

    summary = {
        "verdict": res["verdict"],
        "ai_act_pass": res["ai_act_pass"],
        "completeness_score": res["evaluation"]["completeness_score"],
        "gap_score": res["evaluation"]["gap_score"],
        "seal_sha256": res["sealed_report"]["seal"]["seal_sha256"] if res["sealed_report"] else None,
        "blockers": res["evaluation"]["blockers"],
        "payload": res["evaluation"]["payload"],
    }
    print(json.dumps(summary, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
