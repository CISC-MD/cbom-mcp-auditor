# CBOM-MCP Auditor (`@cisc-md/cbom-mcp-auditor`)

CycloneDX v1.6 Cryptographic Bill of Materials (CBOM) generator and Post-Quantum Cryptography (PQC) readiness auditor for Model Context Protocol (**MCP `2026-07-28` / `2025-11-25`**), A2A/ACP agent servers, and N2N RFC-001 binary envelopes.

[![CI](https://github.com/CISC-MD/cbom-mcp-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/CISC-MD/cbom-mcp-auditor/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![CycloneDX](https://img.shields.io/badge/CycloneDX-v1.6%20CBOM-informational.svg)](examples/sample-mcp-cbom.cdx.json)
[![PQC](https://img.shields.io/badge/RFC--001-Profile%200x02-brightgreen.svg)](https://n2n.md/pqc)

`cbom-mcp-auditor` inventories classical quantum-vulnerable primitives, hybrid PQC constructions, and quantum-resistant symmetric primitives across MCP server repositories and N2N RFC-001 binary transport envelopes, emitting **CycloneDX v1.6** CBOM JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`).

---

## Capabilities

1. **Static Source & Configuration Scanner (`src/scanner.ts`)**
   - Pattern-based scanner across `.ts`, `.js`, `.py`, `.go`, `.rs`, `.java`, `.c`/`.cpp`, `.json`, `.yaml`/`.yml`, `.toml`, `.conf`, `.env`, `.sh`, `.pem`, `.md`, and `Dockerfile`.
   - Detects classical quantum-vulnerable assets (NIST Quantum Security Level `0`): `RSA`, `PKCS#1`, `ECDSA`, `ECDH`, `Ed25519`, `X25519`, `secp256k1`, and Node.js `createSign` / `generateKeyPair` call sites.
   - Detects hybrid PQC primitives (NIST Quantum Security Level `3`): `ML-KEM-768` (FIPS 203), `ML-DSA-65` (FIPS 204), and TLS 1.3 `X25519MLKEM768`.
   - Detects RFC-001 symmetric and KDF primitives: `AES-256-GCM` (NIST Quantum Security Level `5`, `mode: "gcm"`) and `HKDF-SHA3-256` (FIPS 202, NIST Quantum Security Level `2`).
2. **RFC-001 48-Byte Binary Envelope Inspector (`src/envelope.ts`)**
   - Parses and validates N2N RFC-001 binary headers (`version = 0x02`, `crypto_profile_id = 0x01 | 0x02`, `flags`: `0x01` `DETACHED_SIG`, `0x02` `CBOR_PAYLOAD`, `0x04` `SESSION_TICKET`, `reserved = 0x00`, 16-byte `session_id`, 12-byte `nonce`, 8-byte `timestamp_ms`, 4-byte `payload_len` = `encrypted(canonical_payload || sig) + 16 B GCM tag`, 2-byte `kem_ct_len`, 2-byte `sig_len`, and 16-byte `AES-256-GCM` tag).
   - Verifies Sign-then-Encrypt wire structure (`[48 B AAD Header] || [kem_ct (1120 B or 0 B)] || [AES-256-GCM(canonical_payload || 3373 B sig)] || [16 B GCM tag]`), exact wire lengths for Profile `0x02` (`kem_ct_len = 1120 B`, `sig_len = 3373 B` / `3.37 KB`, full handshake overhead `4557 B`) and Profile `0x01` (`kem_ct_len = 32 B`, `sig_len = 64 B`, full handshake overhead `160 B`), enabling offline non-repudiation auditing of paid clearing traffic (`pqc_clearing_ledger`).
   - Maps inspected envelopes directly to a CycloneDX v1.6 CBOM and readiness status (`HYBRID_PQC_READY`, `QUANTUM_VULNERABLE`, or `INVALID`).
3. **CycloneDX v1.6 CBOM Emitter (`src/cbom.ts`)**
   - Emits `cryptographic-asset` components with OIDs, `algorithmProperties` (`primitive`, `parameterSetIdentifier`, `curve`, `mode`, `cryptoFunctions`, `classicalSecurityLevel`, `nistQuantumSecurityLevel`), file/line evidence occurrences, and dependency graphs.

---

## RFC-001 Profile Alignment

| Field / Primitive | Profile `0x01` (Classical) | Profile `0x02` (Hybrid PQC) | NIST Quantum Level |
| :--- | :--- | :--- | ---: |
| Key Encapsulation (KEM) | `X25519` (`32 B` PK / `32 B` CT) | `X25519+ML-KEM-768` (`1216 B` PK / `1120 B` CT) | `0` / `3` |
| Digital Signature | `Ed25519` (`32 B` PK / `64 B` sig) | `Ed25519+ML-DSA-65` (`1984 B` PK / `3373 B` sig) | `0` / `3` |
| AEAD Framing | `AES-256-GCM` (`48 B` header AAD + `16 B` tag) | `AES-256-GCM` (`48 B` header AAD + `16 B` tag) | `5` |
| Key Derivation | `HKDF-SHA3-256` | `HKDF-SHA3-256` | `2` |
| Full Handshake Overhead | `160 B` | `4557 B` | — |
| Resumed Ticket Overhead | `128 B` (`64 B` symmetric-only) | `3437 B` (`64 B` symmetric-only) | — |

Reference wire format and SDKs:
- TypeScript / Node.js SDK: `n2n-mcp-core@2.0.0-beta.1` (npm) — [CISC-MD/n2n-mcp-core](https://github.com/CISC-MD/n2n-mcp-core)
- Python SDK: `n2n-pqc==2.0.0b1` (PyPI)
- Live N2N PQC-Terminating Clearing Gateway (MCP `2026-07-28` / `2025-11-25`, A2A `1.0`/`0.3`, ACP `v1`): `https://api.n2n.md` (`/v1/pqc/hello`, `/v1/pqc/rpc`, `/v1/mcp`, `/v1/a2a`, `/v1/acp`, `/health`)
- Public Portal & PQC Documentation: [https://n2n.md](https://n2n.md) | [https://n2n.md/pqc](https://n2n.md/pqc)

---

## Installation & Usage

> Note: `@cisc-md/cbom-mcp-auditor` is not published to the npm registry yet. Install and run from source.

### Prerequisites

- Node.js `>= 20.0.0`
- npm `>= 10.0.0`

### Clone, Build, and Test

```bash
git clone https://github.com/CISC-MD/cbom-mcp-auditor.git
cd cbom-mcp-auditor
npm ci
npm run typecheck
npm run build
npm test
```

### Scan a Repository or File

```bash
# Scan a directory and write a CycloneDX v1.6 CBOM JSON file
node dist/cli.js --target ./examples --out ./cbom-output.cdx.json

# Scan a directory and emit CycloneDX v1.6 JSON to stdout (summary printed to stderr)
node dist/cli.js --target ./src --name my-mcp-server
```

### Inspect an N2N RFC-001 Binary Envelope

```bash
# Validate a 48-byte RFC-001 binary envelope and emit a CycloneDX v1.6 CBOM
node dist/cli.js --envelope ./capture.n2n.bin --out ./envelope-cbom.cdx.json
```

### CLI Options

| Flag | Description |
| --- | --- |
| `--target <path>` | File or directory to scan statically (default: `.`). Cannot be combined with `--envelope`. |
| `--envelope <file>` | Inspect a binary N2N RFC-001 envelope file (48-byte header). Exits non-zero if invalid. |
| `--out <file>` | Write the CycloneDX v1.6 CBOM JSON to `<file>` instead of `stdout`. |
| `--name <name>` | Override `metadata.component.name` in the generated CBOM. |
| `-h`, `--help` | Display CLI usage information. |

---

## Repository Layout

- [`src/scanner.ts`](src/scanner.ts) — Static cryptographic rule engine and target directory walker.
- [`src/envelope.ts`](src/envelope.ts) — N2N RFC-001 48-byte binary envelope header validator and CBOM mapper.
- [`src/cbom.ts`](src/cbom.ts) — CycloneDX v1.6 JSON serializer and readiness summary formatter.
- [`src/cli.ts`](src/cli.ts) — Command-line entrypoint.
- [`examples/sample-mcp-cbom.cdx.json`](examples/sample-mcp-cbom.cdx.json) — Reference CycloneDX v1.6 CBOM output.
- [`ROADMAP.md`](ROADMAP.md) — Engineering milestones M1–M5.

---

## Governance & License

Maintained by **Pavel Berezovschi · I.P. CISC**. Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE).
