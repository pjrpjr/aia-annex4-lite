# Handoff — MAINLINE-M15-AIA-ANNEX4-LITE

- **Git Branch**: `cloud/mainline-m15-aia-annex4-lite` (base `0d00b71`)
- **Foreman Domain**: `ambition-90card` (Wave 1 -> Wave 2)
- **Verdict**: `PASS_VERIFIED` (0 external `pip` dependencies, Python 3.12 stdlib + OpenSSL)

## Files Changed
- **Added** `adapters/eu_ai_act_annex_iv/annex_iv_auditor.py`: 9 deterministic Annex IV section auditors (`Annex IV(1)`–`Annex IV(9)`), 23 mandatory evidence controls, 100-point weighted completeness & gap-scoring engine, inline-content & on-disk `artifact_path` SHA-256 verification (with path-traversal/empty-file rejection), duplicate/placeholder digest checks, canonical audit report SHA-256, and tamper-evident report seal construction/verification.
- **Modified** `adapters/eu_ai_act_annex_iv/ai_act_seal.py`: integrated Annex IV auditors into `evaluate_ai_act_package`, hardened fail-closed type/anti-bypass gates (Art. 5 string-flag bypass, Art. 14/15 string-boolean & `NaN`/`Inf` bypasses, Art. 19 strict int retention, Art. 12 duplicate `event_id` & digest checks), added `verify_sealed_ai_act_report`, hardened `verify_ai_act_bundle`, and expanded CLI (`--audit-only`, `--key-dir`, `--ledger`, `--evidence-root`, `--out-report`, `--verify-report`, `--verify-bundle`).
- **Modified** `adapters/eu_ai_act_annex_iv/__init__.py`: exported all 9 section auditors, specs, and report seal verifiers.
- **Modified** `test_standalone.py`, `.github/workflows/ci.yml`, `README.md`: added missing-evidence fail-closed smoke test, updated CI to run full discovery suite with `-W error::ResourceWarning`, updated CLI/test docs.
- **Added** `tests/__init__.py`, `tests/test_annex_iv_auditors.py`, `tests/test_fail_closed_checks.py`, `tests/test_tamper_evident_seals.py`: 28 new unit/integration/CLI tests across auditing, fail-closed checks, and tamper-evident report seals.
- **Added** `SOTA_SCOREBOARD.json`, `HANDOFF.md`.

## Exact Passing Test Command
```bash
python3 -W error::ResourceWarning -m unittest discover -s . -p "test_*.py" -v
```

## Measured Results
- **Tests**: `30/30 PASS` (`0` skipped, `0` failures, `0` `ResourceWarning`s), plus `test_standalone.py` `2/2 PASS`.
- **Completeness & Gap Scoring**:
  - Valid 9-section / 23-control package: `100.00%` completeness, `0.00` gap, `PASS_EU_AI_ACT_ANNEX_IV_SEALED`.
  - Missing 1 control (`training_validation_data_governance_art10`): `98.22%` completeness, `1.78` gap, fail-closed (`exit_code=2`, `certificate=None`, `sealed_report=None`).
  - Missing 1 section (`5_risk_management_art9`): `86.00%` completeness, `14.00` gap, fail-closed.
- **Deterministic Cryptographic Digests**:
  - `annex_iv_audit.report_sha256`: `ec6f773c39761de4c3d44ef84398636f0cf66d810c2c2bddbf850e3e6f1acb24`
  - `annex_iv_merkle_root`: `2f6aaba5edb4d164e366cd595cd3aa034d70fd429a26189a6b317e7b05ad87c3`
  - `annex_iv_evidence_merkle_root`: `81b571ef10b012f08c66b3e68c418f82456585b10cbaa3422aa7d27e6c03dc89`
  - `external_receipts_sha256`: `8ddb1f9aa2948932a3e29db0dab0e81f8959385e7e1db5d22441c29be8b12d5d`
- **CLI Verification**: `--out-report` + `--verify-report` returns `exit 0` (`VERIFIED_SEALED_AI_ACT_REPORT`); mutating any byte returns `exit 2` (`annex_iv_audit_report_sha256_mismatch`).

## Wave+1 Follow-Up (Owning Foreman)
1. Add ephemeral OpenSSL TSA CA test fixtures to exercise `attach_rfc3161_tsr` + CA-verified `.tsr` verification end-to-end offline.
2. Add `--format sarif` / CSV gap-report export for CI/CD pull-request annotations on Annex IV compliance gaps.
3. Update `docs/index.html` offline browser simulator to mirror all 9 weighted Annex IV sections and control-level gap scoring.
