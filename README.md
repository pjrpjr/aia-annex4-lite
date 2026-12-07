# aia-annex4-lite — EU AI Act (EU) 2024/1689 High-Risk Annex IV & Art. 12 Log Sealer

> **EU AI ACT (EU) 2024/1689 · ANNEX IV + ART. 12 · EUR 15M/3% & 35M/7% FINES** · Zero external `pip` dependencies (Python 3.10+ stdlib + native `openssl` Ed25519 + RFC 3161 TSA) · MIT License

- **Interactive Zero-CDN Browser Verifier**: https://pjrpjr.github.io/aia-annex4-lite/
- **Flagship Verification Hub**: https://pjrpjr.github.io/ (`llms.txt`: https://pjrpjr.github.io/llms.txt)
- **12-Tool Zero-Dep MCP Server (`v0.3.0`)**: https://github.com/pjrpjr/sovereign-verify-mcp
- **Homebrew Tap**: `brew tap pjrpjr/sovereign && brew install aia-annex4-lite`
- **Live Paid x402 Base USDC Agent API**: https://store-v2.206.189.67.53.sslip.io/x402/info

## Deterministic Annex IV Completeness & Gap-Scoring Verifier

- **9 Statutory Annex IV Section Auditors** (`Annex IV(1)`–`Annex IV(9)`, 23 mandatory evidence controls, exact 100-point weighted completeness & gap scoring).
- **Fail-Closed Missing-Evidence & Anti-Bypass Gates**: rejects missing sections/controls, placeholder/empty-file SHA-256 digests, duplicate section/control hashes, inline/on-disk artifact hash mismatches, Art. 5 prohibited practices, strict-type Art. 14/15/19 bypasses, and Art. 12 hash-chain tampering without issuing any certificate or seal.
- **Tamper-Evident Report Seals**: binds the deterministic Annex IV audit report SHA-256, section & evidence Merkle roots, Annex V EU DoC SHA-256, RFC 3161 TSQ anchor, and bilateral Provider QMS + Conformity Assessor Ed25519 signatures for offline verification.

## Quickstart (`uvx`, Zero Install)

```bash
uvx --from git+https://github.com/pjrpjr/aia-annex4-lite aia-annex4

# Deterministic Annex IV completeness & gap-scoring audit (no signing)
python3 -m adapters.eu_ai_act_annex_iv.ai_act_seal --audit-only

# Seal a compliant package and offline-verify its tamper-evident report seal
python3 -m adapters.eu_ai_act_annex_iv.ai_act_seal --key-dir /tmp/aia-keys --out-report /tmp/sealed_report.json
python3 -m adapters.eu_ai_act_annex_iv.ai_act_seal --verify-report /tmp/sealed_report.json
```

## Verification & Tests

```bash
python3 -W error::ResourceWarning -m unittest discover -s . -p "test_*.py" -v
```

## Enterprise Air-Gapped Readiness

Open a structured pilot request: https://github.com/pjrpjr/aia-annex4-lite/issues/new/choose
