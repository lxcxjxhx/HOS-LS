---
name: security-audit
description: Harness-first security audit workflow with deterministic candidates and independent AI verification.
version: "1"
allowed-tools: security_scan, audit_review, harness_inspect
---

# Security Audit Skill

Use the configured HOS-LS harness tools to audit code without executing target code.

1. Read the target only through allowed roots and read-only tools.
2. Collect deterministic candidates with `security_scan` or `audit_review`.
3. Treat rule hits as candidates, not proof of exploitability.
4. Verify candidates with an independent verifier context; require code evidence, impact, and a concrete fix.
5. Mark missing tools or failed verification explicitly (`not_run`, `needs_validation`, or `tool_error`).
6. Never run arbitrary shell commands or scripts shipped with a skill.
7. Report only supported findings with file, line, evidence status, and recommendation.

Output contract: JSON findings with `status` in `confirmed|needs_validation|rejected|not_run`, `severity`,
`confidence` in `[0,1]`, location, evidence, recommendation, and `schema_version`.
