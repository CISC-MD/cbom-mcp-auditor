# CBOM-MCP Auditor (`cbom-mcp-auditor`)

**CycloneDX v1.6 Cryptographic Bill of Materials (CBOM) Generator & Post-Quantum Cryptography (PQC) / Crypto-Agility Auditor for Model Context Protocol (MCP) Servers and N2N Envelopes.**

[![CI](https://github.com/CISC-MD/cbom-mcp-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/CISC-MD/cbom-mcp-auditor/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![CycloneDX](https://img.shields.io/badge/CycloneDX-v1.6%20CBOM-informational.svg)](examples/sample-mcp-cbom.cdx.json)
[![PQC](https://img.shields.io/badge/PQC-ML--KEM--768%20%7C%20ML--DSA--65-brightgreen.svg)](https://n2n.md/pqc)

`CBOM-MCP` is an open-source supply-chain security auditor designed to inventory classical and hybrid Quantum-Resistant cryptographic primitives across AI agent tooling, Model Context Protocol (MCP) servers, TLS 1.3 transports, and signed N2N cryptographic envelopes.

---

## Architecture Overview

`CBOM-MCP` combines static source discovery with planned dynamic handshake inspection and policy-as-code evaluation to emit standards-compliant **CycloneDX v1.6 CBOM** JSON documents:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           CBOM-MCP Auditor                              │
├─────────────────────────────┬───────────────────────────────────────────┤
│ 1. Static Code & Config     │ 2. Dynamic Transport & Envelope Inspector │
│    Scanner (MVP Active)     │    (M2 Planned)                           │
│  - heuristic/pattern-based  │  - TLS 1.3 hybrid key share probing       │
│    MVP (AST planned in M2)  │    (`X25519MLKEM768`)                     │
│  - Classical primitives:    │  - JSON/Detached N2N envelopes            │
│    RSA, ECDSA, ECDH,        │    (`X-N2N-Sig-*`) & open `/v1/register`  │
│    Ed25519, X25519,         │    manifests (binary RFC-001 envelopes    │
│    PKCS#1, secp256k1,       │    use Sign-then-Encrypt)                 │
│    Node crypto APIs         │  - Negotiated cipher & downgrade checks   │
│  - Hybrid PQC markers:      │                                           │
│    ML-KEM-768, ML-DSA-65,   │                                           │
│    X25519MLKEM768           │                                           │
└──────────────┬──────────────┴─────────────────────┬─────────────────────┘
               │                                    │
               ▼                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│               CycloneDX v1.6 CBOM Generator (`src/cbom.ts`)             │
│  - `bomFormat: "CycloneDX"`, `specVersion: "1.6"`                       │
│  - `components[]` of type `cryptographic-asset` with `cryptoProperties` │
│  - OIDs, primitive classes, `nistQuantumSecurityLevel` (0–6)            │
│  - Evidence occurrences (file path + line numbers)                      │
└──────────────┬──────────────────────────────────────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Policy & CI/CD Reporting (M3–M4)                                       │
│  - NIS2 & EU Coordinated PQC Transition Roadmap readiness summary       │
│  - SARIF & GitHub Actions / GitLab CI gates                             │
└─────────────────────────────────────────────────────────────────────────┘
```

### Target Cryptographic Profiles

- **Classical Quantum-Vulnerable Assets (NIST Quantum Security Level 0):** `RSA-2048`, `RSA-4096`, `ECDSA` (`P-256`, `secp256k1`), `ECDH`, `Ed25519`, `X25519`, `PKCS#1`, and classical Node.js `crypto` signing/key-generation call sites (`createSign`, `generateKeyPair`).
- **Hybrid Post-Quantum Cryptography (PQC) / Crypto-Agility Targets:**
  - Key Establishment: **`X25519 + ML-KEM-768`** (NIST FIPS 203, TLS 1.3 hybrid group `X25519MLKEM768`, NIST Quantum Security Level 3).
  - Digital Signatures: **`Ed25519 + ML-DSA-65`** (NIST FIPS 204, NIST Quantum Security Level 3).

---

## Open-Source Ecosystem & Governance

`cbom-mcp-auditor` is developed and maintained under open non-profit governance by **I.P. CISC — Centrul pentru Inovație și Securitate Cibernetică** as part of the open-source PQC & Crypto-Agility ecosystem:

- **Reference Hybrid PQC MCP Core:** [CISC-MD/n2n-mcp-core](https://github.com/CISC-MD/n2n-mcp-core)
- **Public PQC Research & Architecture Portal:** [https://n2n.md/pqc](https://n2n.md/pqc)
- **Sample CycloneDX v1.6 CBOM:** [`examples/sample-mcp-cbom.cdx.json`](examples/sample-mcp-cbom.cdx.json)
- **Milestone Plan (M1–M5):** [`ROADMAP.md`](ROADMAP.md)

---

## Quickstart

### Prerequisites

- Node.js `>= 20.0.0`
- npm `>= 10.0.0`

### Install & Run Tests

```bash
npm install
npx tsc --noEmit
npm test
```

### Run the CLI Scanner

Scan any directory or file and emit a CycloneDX v1.6 CBOM JSON document:

```bash
# Build once
npm run build

# Scan a target directory and write CycloneDX v1.6 CBOM to a file
node dist/cli.js --target ./examples --out ./cbom-output.cdx.json

# Or via npx bin
npx cbom-mcp-auditor --target ./src

# Or print CycloneDX v1.6 JSON directly to stdout (summary is printed to stderr)
node dist/cli.js --target ./src
```

### CLI Options

| Flag | Description |
| --- | --- |
| `--target <path>` | Target file or directory to scan (defaults to current working directory `.`). |
| `--out <file>` | Write the CycloneDX v1.6 CBOM JSON to `<file>` instead of `stdout`. |
| `--name <name>` | Override the root component name in `metadata.component.name`. |
| `--help`, `-h` | Display CLI usage information. |

---

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) for full terms.
