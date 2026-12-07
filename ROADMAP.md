# CBOM-MCP Auditor Roadmap (M1–M5)

This roadmap defines the five engineering milestones for **CBOM-MCP Auditor (`CISC-MD/cbom-mcp-auditor`)**, an open-source Apache-2.0 CycloneDX v1.6 Cryptographic Bill of Materials (CBOM) generator and Post-Quantum Cryptography (PQC) / Crypto-Agility supply-chain auditor for Model Context Protocol (MCP) servers and N2N cryptographic envelopes.

Governance: **I.P. CISC (Centrul de Inovații și Securitate Cibernetică)** — [https://n2n.md/pqc](https://n2n.md/pqc) | Companion core: [CISC-MD/n2n-mcp-core](https://github.com/CISC-MD/n2n-mcp-core).

---

## M1 — CycloneDX v1.6 CBOM & AST Discovery
**Status:** In Progress (TRL 3–4 MVP CLI & schema emitter landed)

- Static source and configuration scanner detecting classical quantum-vulnerable primitives (`RSA`, `ECDSA`, `ECDH`, `Ed25519`, `X25519`, `PKCS#1`, `secp256k1`, `createSign`, `generateKeyPair`) and hybrid Post-Quantum Cryptography (PQC) markers (`ML-KEM-768`, `ML-DSA-65`, `X25519MLKEM768`).
- Full TypeScript/JavaScript & Python AST-level cryptographic call-graph discovery to eliminate regex false positives and resolve transitive crypto library imports.
- Standards-compliant **CycloneDX v1.6 CBOM** JSON output (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`) with `cryptographic-asset` components, OIDs, `algorithmProperties`, `nistQuantumSecurityLevel`, and file/line evidence occurrences.

## M2 — Dynamic Endpoint & MCP Handshake Inspector
**Status:** Planned

- Active TLS 1.3 handshake prober verifying hybrid Quantum-Resistant key agreement (`X25519 + ML-KEM-768` / `X25519MLKEM768`), certificate signature chains, and downgrade resistance.
- MCP transport (stdio / SSE / Streamable HTTP) and N2N signed envelope inspector validating hybrid signature schemes (`Ed25519 + ML-DSA-65`) and crypto-agility negotiation headers.
- Correlation of runtime protocol evidence with static CBOM components.

## M3 — Supply-Chain Policy Engine for NIS2 & EU PQC
**Status:** Planned

- Declarative policy-as-code engine evaluating generated CBOMs against **EU NIS2 Directive** cryptographic risk controls and the **EU Coordinated Implementation Roadmap for Transition to Post-Quantum Cryptography**.
- Built-in policy profiles for classifying "Harvest Now, Decrypt Later" (HNDL) exposure across high-sensitivity MCP tool servers, credential brokers, and long-lived N2N channels.
- Actionable Crypto-Agility remediation guidance mapping classical findings to `X25519 + ML-KEM-768` and `Ed25519 + ML-DSA-65` migration paths.

## M4 — CI/CD GitHub Actions / GitLab CI & SARIF
**Status:** Planned

- Reusable GitHub Actions workflow and GitLab CI template for automated CBOM generation and PQC regression gating on pull requests.
- **SARIF v2.1.0** report emitter for native GitHub Code Scanning / GitLab Security Dashboard annotations.
- Deterministic CBOM diffing to detect newly introduced quantum-vulnerable primitives in third-party MCP dependencies.

## M5 — Public Benchmark Scan of 200+ OSS MCP Servers & Docs
**Status:** Planned

- Reproducible open-source benchmark study scanning 200+ public MCP servers and SDKs to establish the baseline PQC readiness of the MCP ecosystem.
- Published aggregate dataset (anonymized/open-source CBOM corpus), methodology report, and operator migration guides on [https://n2n.md/pqc](https://n2n.md/pqc).
- Final v1.0.0 release, security audit hardening, and long-term community stewardship documentation under I.P. CISC.
