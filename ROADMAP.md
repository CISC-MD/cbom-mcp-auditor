# CBOM-MCP Auditor Roadmap (M1–M5)

Engineering milestones for **`CISC-MD/cbom-mcp-auditor`**, an Apache-2.0 CycloneDX v1.6 Cryptographic Bill of Materials (CBOM) generator and Post-Quantum Cryptography (PQC) auditor for Model Context Protocol (MCP `2024-11-05`) servers and N2N RFC-001 envelopes.

Maintainer: **I.P. CISC** | Portal: [https://n2n.md](https://n2n.md) ([PQC docs](https://n2n.md/pqc)) | Reference core: [CISC-MD/n2n-mcp-core](https://github.com/CISC-MD/n2n-mcp-core) (`n2n-mcp-core@2.0.0-beta.1` / `n2n-pqc==2.0.0b1`).

---

## M1 — CycloneDX v1.6 CBOM, RFC-001 Header Inspector & AST Discovery
**Status:** In Progress (CLI, static scanner, 48-byte RFC-001 envelope inspector, and CycloneDX v1.6 emitter landed)

- Static source and configuration discovery covering classical primitives (`RSA`, `PKCS#1`, `ECDSA`, `ECDH`, `Ed25519`, `X25519`, `secp256k1`, `createSign`, `generateKeyPair`), hybrid PQC primitives (`ML-KEM-768`, `ML-DSA-65`, `X25519MLKEM768`), and quantum-resistant symmetric/KDF primitives (`AES-256-GCM`, `HKDF-SHA3-256`).
- Binary N2N RFC-001 48-byte header validation for Profile `0x01` (`X25519`, `Ed25519`) and Profile `0x02` (`X25519+ML-KEM-768`, `Ed25519+ML-DSA-65`, `AES-256-GCM`, `HKDF-SHA3-256`) across full-handshake, `SESSION_TICKET`, and `DETACHED_SIG` frames.
- Standards-compliant CycloneDX v1.6 CBOM JSON output (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`) with OIDs, `algorithmProperties`, `nistQuantumSecurityLevel`, and file/line evidence.
- Planned completion for M1: TypeScript/JavaScript and Python AST call-graph extraction to reduce pattern-matching false positives and resolve transitive cryptographic imports.

## M2 — Live Endpoint & MCP `2024-11-05` Handshake Prober
**Status:** Planned

- Active TLS 1.3 handshake probe verifying hybrid key share negotiation (`X25519MLKEM768`), certificate signature chains, and downgrade resistance.
- Live N2N RFC-001 HTTP transport probe targeting `/v1/pqc/hello`, `/v1/pqc/rpc`, `/v1/mcp`, and `/health` (matching `https://api.n2n.md`) to validate monotonic profile pinning (`0x02`), transcript signature `T_neg`, and downgrade error handling (`-32041`).
- Correlation of runtime transport observations with static CBOM components.

## M3 — Policy Engine for NIS2 & EU PQC Transition
**Status:** Planned

- Declarative policy evaluation over generated CycloneDX v1.6 CBOMs aligned with EU NIS2 Directive (EU 2022/2555) cryptographic controls and European Commission Recommendation (EU) 2024/1101 on the transition to Post-Quantum Cryptography.
- Risk classification for Harvest Now, Decrypt Later (HNDL) exposure across MCP tool servers, credential brokers, and persistent N2N channels.
- Remediation mapping from classical primitives to RFC-001 Profile `0x02` (`X25519+ML-KEM-768`, `Ed25519+ML-DSA-65`, `AES-256-GCM`).

## M4 — CI/CD Integrations & SARIF v2.1.0 Reporting
**Status:** Planned

- Reusable GitHub Actions workflow and GitLab CI template for automated CBOM generation and PQC policy gates on pull requests.
- SARIF v2.1.0 output format for GitHub Code Scanning and GitLab Security Dashboard annotations.
- Deterministic CBOM diffing to flag newly introduced classical quantum-vulnerable dependencies.

## M5 — Ecosystem Benchmark Study & v1.0.0 Release
**Status:** Planned

- Reproducible scan of 200+ open-source MCP servers and SDKs to measure baseline PQC adoption across the MCP ecosystem.
- Publication of the aggregate CBOM dataset, methodology notes, and operator migration guides on [https://n2n.md/pqc](https://n2n.md/pqc).
- Package publication (`@cisc-md/cbom-mcp-auditor`) and v1.0.0 release under I.P. CISC.
