import type { CryptoFinding, ScanResult } from './scanner.js';

export const N2N_RFC001_VERSION = 0x02;
export const N2N_HEADER_BYTES = 48;
export const N2N_GCM_TAG_BYTES = 16;

export const N2N_PROFILE_ID = {
  CLASSICAL: 0x01,
  HYBRID_PQC: 0x02
} as const;

export type N2nProfileId =
  (typeof N2N_PROFILE_ID)[keyof typeof N2N_PROFILE_ID];

export const N2N_FLAGS = {
  NONE: 0x00,
  DETACHED_SIG: 0x01,
  CBOR_PAYLOAD: 0x02,
  SESSION_TICKET: 0x04
} as const;

export interface N2nProfileWireSpec {
  readonly profileId: N2nProfileId;
  readonly hex: '0x01' | '0x02';
  readonly name: string;
  readonly kem: string;
  readonly kemPublicKeyBytes: number;
  readonly kemCiphertextBytes: number;
  readonly signature: string;
  readonly signPublicKeyBytes: number;
  readonly signatureBytes: number;
  readonly aead: 'AES-256-GCM';
  readonly kdf: 'HKDF-SHA3-256';
  readonly headerBytes: 48;
  readonly gcmTagBytes: 16;
  readonly fullHandshakeOverheadBytes: number;
}

export const N2N_RFC001_PROFILE_SPECS: Readonly<
  Record<N2nProfileId, N2nProfileWireSpec>
> = {
  [N2N_PROFILE_ID.CLASSICAL]: {
    profileId: N2N_PROFILE_ID.CLASSICAL,
    hex: '0x01',
    name: 'Classical Baseline',
    kem: 'X25519',
    kemPublicKeyBytes: 32,
    kemCiphertextBytes: 32,
    signature: 'Ed25519',
    signPublicKeyBytes: 32,
    signatureBytes: 64,
    aead: 'AES-256-GCM',
    kdf: 'HKDF-SHA3-256',
    headerBytes: 48,
    gcmTagBytes: 16,
    fullHandshakeOverheadBytes: 160
  },
  [N2N_PROFILE_ID.HYBRID_PQC]: {
    profileId: N2N_PROFILE_ID.HYBRID_PQC,
    hex: '0x02',
    name: 'Hybrid PQC',
    kem: 'X25519+ML-KEM-768',
    kemPublicKeyBytes: 1216,
    kemCiphertextBytes: 1120,
    signature: 'Ed25519+ML-DSA-65',
    signPublicKeyBytes: 1984,
    signatureBytes: 3373,
    aead: 'AES-256-GCM',
    kdf: 'HKDF-SHA3-256',
    headerBytes: 48,
    gcmTagBytes: 16,
    fullHandshakeOverheadBytes: 4557
  }
};

export type N2nEnvelopeDirection = 'tx' | 'rx' | 'unknown';

export type N2nEnvelopeFrameMode =
  | 'full-handshake'
  | 'resumed-attested'
  | 'resumed-symmetric'
  | 'detached-signature';

export interface N2nEnvelopeFlags {
  readonly raw: number;
  readonly detachedSig: boolean;
  readonly cborPayload: boolean;
  readonly sessionTicket: boolean;
}

export interface N2nEnvelopeInspection {
  readonly valid: boolean;
  readonly issues: readonly string[];
  readonly version: number;
  readonly profileId: N2nProfileId | null;
  readonly profileHex: string;
  readonly profileName: string;
  readonly flags: N2nEnvelopeFlags;
  readonly reserved: number;
  readonly sessionIdHex: string;
  readonly nonceHex: string;
  readonly direction: N2nEnvelopeDirection;
  readonly sequenceNumber: bigint;
  readonly timestampMs: number;
  readonly payloadLen: number;
  readonly kemCtLen: number;
  readonly sigLen: number;
  readonly totalFrameBytes: number;
  readonly frameMode: N2nEnvelopeFrameMode;
  readonly readinessStatus: 'HYBRID_PQC_READY' | 'QUANTUM_VULNERABLE' | 'INVALID';
  readonly scanResult: ScanResult;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i] ?? 0;
    out += byte.toString(16).padStart(2, '0');
  }
  return out;
}

function buildEnvelopeFindings(
  profileId: N2nProfileId,
  sourceName: string,
  kemCtLen: number,
  sigLen: number,
  frameMode: N2nEnvelopeFrameMode
): CryptoFinding[] {
  const findings: CryptoFinding[] = [];
  const profileLabel =
    profileId === N2N_PROFILE_ID.HYBRID_PQC ? '0x02' : '0x01';

  findings.push({
    ruleId: 'aes-256-gcm',
    name: 'AES-256-GCM',
    category: 'quantum-safe-symmetric',
    assetType: 'algorithm',
    primitive: 'ae',
    oid: '2.16.840.1.101.3.4.1.46',
    nistQuantumSecurityLevel: 5,
    classicalSecurityLevel: 256,
    parameterSetIdentifier: '256',
    mode: 'gcm',
    cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
    remediation:
      'Maintain AES-256-GCM with unique 12-byte nonces and 48-byte RFC-001 header AAD binding',
    file: sourceName,
    line: 1,
    snippet: `RFC-001 profile=${profileLabel} mode=${frameMode} 48B header AAD + 16B GCM tag`
  });

  findings.push({
    ruleId: 'hkdf-sha3-256',
    name: 'HKDF-SHA3-256',
    category: 'quantum-safe-symmetric',
    assetType: 'algorithm',
    primitive: 'kdf',
    oid: '2.16.840.1.101.3.4.2.8',
    nistQuantumSecurityLevel: 2,
    classicalSecurityLevel: 256,
    parameterSetIdentifier: '256',
    cryptoFunctions: ['keyderive'],
    remediation:
      'Maintain FIPS 202 HKDF-SHA3-256 domain-separated KEM combiner and per-nonce session key derivation',
    file: sourceName,
    line: 1,
    snippet: `RFC-001 profile=${profileLabel} HKDF-SHA3-256 session/frame key derivation`
  });

  if (profileId === N2N_PROFILE_ID.HYBRID_PQC) {
    findings.push({
      ruleId: 'ml-kem-768',
      name: 'ML-KEM-768',
      category: 'hybrid-pqc',
      assetType: 'algorithm',
      primitive: 'kem',
      oid: '2.16.840.1.101.3.4.4.2',
      nistQuantumSecurityLevel: 3,
      classicalSecurityLevel: 192,
      parameterSetIdentifier: '768',
      cryptoFunctions: ['keygen', 'encapsulate', 'decapsulate'],
      remediation:
        'Maintain NIST FIPS 203 ML-KEM-768 hybrid configuration (X25519+ML-KEM-768, RFC-001 Profile 0x02)',
      file: sourceName,
      line: 1,
      snippet: `RFC-001 profile=0x02 X25519+ML-KEM-768 kem_ct_len=${kemCtLen}`
    });

    findings.push({
      ruleId: 'ml-dsa-65',
      name: 'ML-DSA-65',
      category: 'hybrid-pqc',
      assetType: 'algorithm',
      primitive: 'signature',
      oid: '2.16.840.1.101.3.4.3.18',
      nistQuantumSecurityLevel: 3,
      classicalSecurityLevel: 192,
      parameterSetIdentifier: '65',
      cryptoFunctions: ['keygen', 'sign', 'verify'],
      remediation:
        'Maintain NIST FIPS 204 ML-DSA-65 conjunctive hybrid configuration (Ed25519+ML-DSA-65, RFC-001 Profile 0x02)',
      file: sourceName,
      line: 1,
      snippet: `RFC-001 profile=0x02 Ed25519+ML-DSA-65 sig_len=${sigLen}`
    });
  } else {
    findings.push({
      ruleId: 'x25519',
      name: 'X25519',
      category: 'classical-vulnerable',
      assetType: 'algorithm',
      primitive: 'key-agree',
      oid: '1.3.101.110',
      nistQuantumSecurityLevel: 0,
      classicalSecurityLevel: 128,
      curve: 'curve25519',
      cryptoFunctions: ['keygen', 'keyderive'],
      remediation:
        'Upgrade peer negotiation from RFC-001 Profile 0x01 to Profile 0x02 (X25519+ML-KEM-768)',
      file: sourceName,
      line: 1,
      snippet: `RFC-001 profile=0x01 classical X25519 kem_ct_len=${kemCtLen}`
    });

    findings.push({
      ruleId: 'ed25519',
      name: 'Ed25519',
      category: 'classical-vulnerable',
      assetType: 'algorithm',
      primitive: 'signature',
      oid: '1.3.101.112',
      nistQuantumSecurityLevel: 0,
      classicalSecurityLevel: 128,
      curve: 'edwards25519',
      cryptoFunctions: ['keygen', 'sign', 'verify'],
      remediation:
        'Upgrade peer attestation from RFC-001 Profile 0x01 to Profile 0x02 (Ed25519+ML-DSA-65)',
      file: sourceName,
      line: 1,
      snippet: `RFC-001 profile=0x01 classical Ed25519 sig_len=${sigLen}`
    });
  }

  return findings;
}

export function inspectN2nEnvelope(
  frame: Uint8Array,
  sourceName = 'n2n-envelope.bin'
): N2nEnvelopeInspection {
  const issues: string[] = [];

  if (frame.length < N2N_HEADER_BYTES + N2N_GCM_TAG_BYTES) {
    issues.push(
      `Frame length ${frame.length} B is smaller than minimum ${N2N_HEADER_BYTES + N2N_GCM_TAG_BYTES} B (48 B header + 16 B GCM tag)`
    );
    return {
      valid: false,
      issues,
      version: frame[0] ?? 0,
      profileId: null,
      profileHex: 'unknown',
      profileName: 'Invalid',
      flags: {
        raw: frame[2] ?? 0,
        detachedSig: false,
        cborPayload: false,
        sessionTicket: false
      },
      reserved: frame[3] ?? 0,
      sessionIdHex: '',
      nonceHex: '',
      direction: 'unknown',
      sequenceNumber: 0n,
      timestampMs: 0,
      payloadLen: 0,
      kemCtLen: 0,
      sigLen: 0,
      totalFrameBytes: frame.length,
      frameMode: 'full-handshake',
      readinessStatus: 'INVALID',
      scanResult: {
        summary: {
          targetPath: sourceName,
          filesScanned: 1,
          totalFindings: 0,
          classicalFindings: 0,
          hybridPqcFindings: 0,
          quantumSafeSymmetricFindings: 0,
          uniqueAlgorithms: [],
          readinessStatus: 'NO_CRYPTO_DETECTED'
        },
        findings: []
      }
    };
  }

  const headerBytes = frame.subarray(0, N2N_HEADER_BYTES);
  const view = new DataView(
    headerBytes.buffer,
    headerBytes.byteOffset,
    N2N_HEADER_BYTES
  );

  const version = headerBytes[0] ?? 0;
  const rawProfile = headerBytes[1] ?? 0;
  const rawFlags = headerBytes[2] ?? 0;
  const reserved = headerBytes[3] ?? 0;
  const sessionId = headerBytes.subarray(4, 20);
  const nonce = headerBytes.subarray(20, 32);
  const timestampMs = Number(view.getBigUint64(32, false));
  const payloadLen = view.getUint32(40, false);
  const kemCtLen = view.getUint16(44, false);
  const sigLen = view.getUint16(46, false);

  const flags: N2nEnvelopeFlags = {
    raw: rawFlags,
    detachedSig: (rawFlags & N2N_FLAGS.DETACHED_SIG) !== 0,
    cborPayload: (rawFlags & N2N_FLAGS.CBOR_PAYLOAD) !== 0,
    sessionTicket: (rawFlags & N2N_FLAGS.SESSION_TICKET) !== 0
  };

  const dirByte = nonce[0] ?? 0;
  const direction: N2nEnvelopeDirection =
    dirByte === 0x01 ? 'tx' : dirByte === 0x02 ? 'rx' : 'unknown';
  const nonceView = new DataView(
    nonce.buffer,
    nonce.byteOffset,
    nonce.byteLength
  );
  const sequenceNumber = nonceView.getBigUint64(4, false);

  if (version !== N2N_RFC001_VERSION) {
    issues.push(
      `Unsupported RFC-001 version 0x${version.toString(16).padStart(2, '0')} (expected 0x02)`
    );
  }

  if (reserved !== 0x00) {
    issues.push(
      `Non-zero reserved header byte 0x${reserved.toString(16).padStart(2, '0')} (expected 0x00)`
    );
  }

  if (direction === 'unknown') {
    issues.push(
      `Invalid nonce direction byte 0x${dirByte.toString(16).padStart(2, '0')} (expected 0x01 TX or 0x02 RX)`
    );
  }

  if (payloadLen < N2N_GCM_TAG_BYTES) {
    issues.push(
      `payload_len ${payloadLen} B is smaller than 16 B AES-256-GCM authentication tag`
    );
  }

  const expectedFrameLen = N2N_HEADER_BYTES + kemCtLen + payloadLen;
  if (frame.length !== expectedFrameLen) {
    issues.push(
      `Frame length mismatch: got ${frame.length} B, expected ${expectedFrameLen} B (48 + ${kemCtLen} + ${payloadLen})`
    );
  }

  const profileId: N2nProfileId | null =
    rawProfile === N2N_PROFILE_ID.CLASSICAL
      ? N2N_PROFILE_ID.CLASSICAL
      : rawProfile === N2N_PROFILE_ID.HYBRID_PQC
        ? N2N_PROFILE_ID.HYBRID_PQC
        : null;

  if (profileId === null) {
    issues.push(
      `Unknown crypto_profile_id 0x${rawProfile.toString(16).padStart(2, '0')} (expected 0x01 or 0x02)`
    );
  } else {
    const spec = N2N_RFC001_PROFILE_SPECS[profileId];

    if (flags.sessionTicket) {
      if (kemCtLen !== 0) {
        issues.push(
          `SESSION_TICKET flag is set but kem_ct_len=${kemCtLen} (expected 0)`
        );
      }
    } else if (kemCtLen !== spec.kemCiphertextBytes) {
      issues.push(
        `Profile ${spec.hex} requires kem_ct_len=${spec.kemCiphertextBytes} B without SESSION_TICKET (got ${kemCtLen} B)`
      );
    }

    if (flags.detachedSig) {
      if (sigLen !== 0) {
        issues.push(
          `DETACHED_SIG flag is set but sig_len=${sigLen} (expected 0)`
        );
      }
    } else if (flags.sessionTicket && sigLen === 0) {
      // Valid symmetric-only resumed frame inside authenticated AEAD tunnel
    } else if (sigLen !== spec.signatureBytes) {
      issues.push(
        `Profile ${spec.hex} requires sig_len=${spec.signatureBytes} B (got ${sigLen} B)`
      );
    }

    if (sigLen > 0 && payloadLen < sigLen + N2N_GCM_TAG_BYTES) {
      issues.push(
        `payload_len ${payloadLen} B is too small for embedded signature (${sigLen} B) + 16 B GCM tag`
      );
    }
  }

  let frameMode: N2nEnvelopeFrameMode = 'full-handshake';
  if (flags.detachedSig) {
    frameMode = 'detached-signature';
  } else if (flags.sessionTicket && sigLen === 0) {
    frameMode = 'resumed-symmetric';
  } else if (flags.sessionTicket) {
    frameMode = 'resumed-attested';
  }

  const valid = issues.length === 0 && profileId !== null;
  const spec = profileId !== null ? N2N_RFC001_PROFILE_SPECS[profileId] : null;
  const findings =
    profileId !== null
      ? buildEnvelopeFindings(
          profileId,
          sourceName,
          kemCtLen,
          sigLen,
          frameMode
        )
      : [];

  let classicalFindings = 0;
  let hybridPqcFindings = 0;
  let quantumSafeSymmetricFindings = 0;
  const uniqueAlgorithms = new Set<string>();

  for (const finding of findings) {
    uniqueAlgorithms.add(finding.name);
    if (finding.category === 'hybrid-pqc') {
      hybridPqcFindings += 1;
    } else if (finding.category === 'quantum-safe-symmetric') {
      quantumSafeSymmetricFindings += 1;
    } else {
      classicalFindings += 1;
    }
  }

  const readinessStatus = !valid
    ? 'INVALID'
    : profileId === N2N_PROFILE_ID.HYBRID_PQC
      ? 'HYBRID_PQC_READY'
      : 'QUANTUM_VULNERABLE';

  const scanResult: ScanResult = {
    summary: {
      targetPath: sourceName,
      filesScanned: 1,
      totalFindings: findings.length,
      classicalFindings,
      hybridPqcFindings,
      quantumSafeSymmetricFindings,
      uniqueAlgorithms: Array.from(uniqueAlgorithms).sort(),
      readinessStatus:
        profileId === null
          ? 'NO_CRYPTO_DETECTED'
          : profileId === N2N_PROFILE_ID.HYBRID_PQC
            ? 'HYBRID_PQC_READY'
            : 'QUANTUM_VULNERABLE'
    },
    findings
  };

  return {
    valid,
    issues,
    version,
    profileId,
    profileHex: spec !== null ? spec.hex : `0x${rawProfile.toString(16).padStart(2, '0')}`,
    profileName: spec !== null ? spec.name : 'Unknown',
    flags,
    reserved,
    sessionIdHex: bytesToHex(sessionId),
    nonceHex: bytesToHex(nonce),
    direction,
    sequenceNumber,
    timestampMs,
    payloadLen,
    kemCtLen,
    sigLen,
    totalFrameBytes: frame.length,
    frameMode,
    readinessStatus,
    scanResult
  };
}

export function formatEnvelopeSummary(
  inspection: N2nEnvelopeInspection
): string {
  const lines = [
    '=== CBOM-MCP RFC-001 N2N Envelope Inspection ===',
    `Source:               ${inspection.scanResult.summary.targetPath}`,
    `Valid RFC-001 header: ${inspection.valid ? 'yes' : 'no'}`,
    `Version:              0x${inspection.version.toString(16).padStart(2, '0')}`,
    `Crypto profile:       ${inspection.profileHex} (${inspection.profileName})`,
    `Frame mode:           ${inspection.frameMode}`,
    `Lengths (B):          header=48 kem_ct=${inspection.kemCtLen} sig=${inspection.sigLen} payload=${inspection.payloadLen} total=${inspection.totalFrameBytes}`,
    `Session ID:           ${inspection.sessionIdHex || 'n/a'}`,
    `Direction / Seq:      ${inspection.direction} / ${inspection.sequenceNumber.toString()}`,
    `Readiness status:     ${inspection.readinessStatus}`
  ];

  if (inspection.issues.length > 0) {
    lines.push(`Validation issues:    ${inspection.issues.join('; ')}`);
  }

  return lines.join('\n');
}
