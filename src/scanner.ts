import * as fs from 'node:fs';
import * as path from 'node:path';

export type CryptoCategory =
  | 'classical-vulnerable'
  | 'hybrid-pqc'
  | 'quantum-safe-symmetric';

export type CryptoPrimitive =
  | 'pke'
  | 'signature'
  | 'key-agree'
  | 'kem'
  | 'ae'
  | 'kdf'
  | 'hash'
  | 'other';

export interface CryptoRule {
  readonly id: string;
  readonly name: string;
  readonly category: CryptoCategory;
  readonly assetType: 'algorithm' | 'protocol';
  readonly primitive: CryptoPrimitive;
  readonly oid: string;
  readonly nistQuantumSecurityLevel: number;
  readonly classicalSecurityLevel: number;
  readonly parameterSetIdentifier?: string;
  readonly curve?: string;
  readonly mode?: string;
  readonly cryptoFunctions: readonly string[];
  readonly remediation: string;
  readonly pattern: RegExp;
}

export interface CryptoFinding {
  readonly ruleId: string;
  readonly name: string;
  readonly category: CryptoCategory;
  readonly assetType: 'algorithm' | 'protocol';
  readonly primitive: CryptoPrimitive;
  readonly oid: string;
  readonly nistQuantumSecurityLevel: number;
  readonly classicalSecurityLevel: number;
  readonly parameterSetIdentifier?: string;
  readonly curve?: string;
  readonly mode?: string;
  readonly cryptoFunctions: readonly string[];
  readonly remediation: string;
  readonly file: string;
  readonly line: number;
  readonly snippet: string;
}

export type PqcReadinessStatus =
  | 'HYBRID_PQC_READY'
  | 'TRANSITIONING'
  | 'QUANTUM_VULNERABLE'
  | 'SYMMETRIC_ONLY'
  | 'NO_CRYPTO_DETECTED';

export interface ScanSummary {
  readonly targetPath: string;
  readonly filesScanned: number;
  readonly totalFindings: number;
  readonly classicalFindings: number;
  readonly hybridPqcFindings: number;
  readonly quantumSafeSymmetricFindings: number;
  readonly uniqueAlgorithms: readonly string[];
  readonly readinessStatus: PqcReadinessStatus;
}

export interface ScanResult {
  readonly summary: ScanSummary;
  readonly findings: readonly CryptoFinding[];
}

export const CRYPTO_RULES: readonly CryptoRule[] = [
  {
    id: 'rsa',
    name: 'RSA',
    category: 'classical-vulnerable',
    assetType: 'algorithm',
    primitive: 'pke',
    oid: '1.2.840.113549.1.1.1',
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 112,
    parameterSetIdentifier: '2048',
    cryptoFunctions: ['keygen', 'sign', 'verify', 'encrypt', 'decrypt'],
    remediation:
      'Migrate to RFC-001 Profile 0x02 hybrid Ed25519+ML-DSA-65 signatures and X25519+ML-KEM-768 key encapsulation',
    pattern: /\b(?:RSA(?:[-_ ]?(?:1024|2048|3072|4096))?|RS256|RS384|RS512)\b/i
  },
  {
    id: 'pkcs1',
    name: 'PKCS#1',
    category: 'classical-vulnerable',
    assetType: 'algorithm',
    primitive: 'pke',
    oid: '1.2.840.113549.1.1.1',
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 112,
    cryptoFunctions: ['sign', 'verify', 'encrypt', 'decrypt'],
    remediation:
      'Replace PKCS#1 RSA padding/keys with RFC-001 Profile 0x02 hybrid PQC envelopes (AES-256-GCM + Ed25519+ML-DSA-65)',
    pattern: /\bPKCS#?1\b/i
  },
  {
    id: 'ecdsa',
    name: 'ECDSA',
    category: 'classical-vulnerable',
    assetType: 'algorithm',
    primitive: 'signature',
    oid: '1.2.840.10045.4.3.2',
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    curve: 'secp256r1',
    cryptoFunctions: ['sign', 'verify'],
    remediation: 'Adopt hybrid Ed25519+ML-DSA-65 digital signatures (RFC-001 Profile 0x02)',
    pattern: /\b(?:ECDSA|ES256|ES384|ES512)\b/i
  },
  {
    id: 'ecdh',
    name: 'ECDH',
    category: 'classical-vulnerable',
    assetType: 'algorithm',
    primitive: 'key-agree',
    oid: '1.3.132.1.12',
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    cryptoFunctions: ['keyderive'],
    remediation:
      'Upgrade classical ECDH key agreement to hybrid X25519+ML-KEM-768 (RFC-001 Profile 0x02 / X25519MLKEM768)',
    pattern: /\b(?:ECDH|createECDH)\b/i
  },
  {
    id: 'ed25519',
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
      'Pair Ed25519 with ML-DSA-65 for conjunctive hybrid signatures (Ed25519+ML-DSA-65, 3373 B)',
    pattern: /\bEd25519\b/i
  },
  {
    id: 'x25519',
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
      'Pair X25519 with ML-KEM-768 for hybrid key encapsulation (X25519+ML-KEM-768, 1120 B ciphertext)',
    pattern: /\bX25519\b(?!MLKEM)/i
  },
  {
    id: 'secp256k1',
    name: 'secp256k1',
    category: 'classical-vulnerable',
    assetType: 'algorithm',
    primitive: 'signature',
    oid: '1.3.132.0.10',
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    curve: 'secp256k1',
    cryptoFunctions: ['keygen', 'sign', 'verify'],
    remediation: 'Transition secp256k1 signing paths to hybrid Ed25519+ML-DSA-65',
    pattern: /\bsecp256k1\b/i
  },
  {
    id: 'node-createsign',
    name: 'NodeCrypto-createSign',
    category: 'classical-vulnerable',
    assetType: 'algorithm',
    primitive: 'signature',
    oid: '1.2.840.113549.1.1.11',
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    cryptoFunctions: ['sign'],
    remediation:
      'Audit createSign call sites and introduce hybrid Ed25519+ML-DSA-65 signing via n2n-mcp-core',
    pattern: /\bcreateSign\s*\(/
  },
  {
    id: 'node-generatekeypair',
    name: 'NodeCrypto-generateKeyPair',
    category: 'classical-vulnerable',
    assetType: 'algorithm',
    primitive: 'pke',
    oid: '1.2.840.113549.1.1.1',
    nistQuantumSecurityLevel: 0,
    classicalSecurityLevel: 128,
    cryptoFunctions: ['keygen'],
    remediation:
      'Audit generateKeyPair key types and provision hybrid PQC key pairs (X25519+ML-KEM-768 / Ed25519+ML-DSA-65)',
    pattern: /\bgenerateKeyPair(?:Sync)?\s*\(/
  },
  {
    id: 'ml-kem-768',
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
    pattern: /\bML[-_]?KEM[-_]?768\b/i
  },
  {
    id: 'ml-dsa-65',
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
    pattern: /\bML[-_]?DSA[-_]?65\b/i
  },
  {
    id: 'x25519-mlkem768',
    name: 'X25519MLKEM768',
    category: 'hybrid-pqc',
    assetType: 'algorithm',
    primitive: 'kem',
    oid: '2.16.840.1.101.3.4.4.2',
    nistQuantumSecurityLevel: 3,
    classicalSecurityLevel: 192,
    parameterSetIdentifier: '768',
    curve: 'curve25519',
    cryptoFunctions: ['keyderive', 'encapsulate', 'decapsulate'],
    remediation:
      'Verify TLS 1.3 peer negotiation enforces X25519MLKEM768 without silent classical downgrade',
    pattern: /\bX25519MLKEM768\b/i
  },
  {
    id: 'aes-256-gcm',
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
    pattern: /\bAES[-_]?256[-_]?GCM\b/i
  },
  {
    id: 'hkdf-sha3-256',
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
    pattern: /\b(?:HKDF[-_ ]?SHA3[-_]?256|(?:hkdf|expand)\s*\(\s*sha3_256)\b/i
  }
];

const IGNORED_DIRS = new Set<string>([
  'node_modules',
  '.git',
  'dist',
  'dist-tests',
  'build',
  'coverage',
  '.next',
  '.venv',
  '__pycache__'
]);

const SCANNABLE_EXTENSIONS = new Set<string>([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.c',
  '.h',
  '.cpp',
  '.hpp',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.conf',
  '.cfg',
  '.ini',
  '.env',
  '.sh',
  '.pem',
  '.md'
]);

function collectFiles(targetPath: string): string[] {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);

  if (stat.isFile()) {
    return [resolved];
  }

  const collected: string[] = [];

  function walk(dirPath: string): void {
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          walk(path.join(dirPath, entry.name));
        }
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (SCANNABLE_EXTENSIONS.has(ext) || entry.name === 'Dockerfile') {
          collected.push(path.join(dirPath, entry.name));
        }
      }
    }
  }

  walk(resolved);
  return collected;
}

export function scanContent(content: string, filePath: string): CryptoFinding[] {
  const findings: CryptoFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (let index = 0; index < lines.length; index++) {
    const lineText = lines[index] ?? '';
    const trimmed = lineText.trim();
    if (trimmed.length === 0) {
      continue;
    }

    for (const rule of CRYPTO_RULES) {
      if (rule.pattern.test(lineText)) {
        findings.push({
          ruleId: rule.id,
          name: rule.name,
          category: rule.category,
          assetType: rule.assetType,
          primitive: rule.primitive,
          oid: rule.oid,
          nistQuantumSecurityLevel: rule.nistQuantumSecurityLevel,
          classicalSecurityLevel: rule.classicalSecurityLevel,
          ...(rule.parameterSetIdentifier !== undefined
            ? { parameterSetIdentifier: rule.parameterSetIdentifier }
            : {}),
          ...(rule.curve !== undefined ? { curve: rule.curve } : {}),
          ...(rule.mode !== undefined ? { mode: rule.mode } : {}),
          cryptoFunctions: rule.cryptoFunctions,
          remediation: rule.remediation,
          file: filePath,
          line: index + 1,
          snippet: trimmed.slice(0, 160)
        });
      }
    }
  }

  return findings;
}

function computeReadinessStatus(
  classicalCount: number,
  hybridPqcCount: number,
  quantumSafeSymmetricCount: number
): PqcReadinessStatus {
  if (
    classicalCount === 0 &&
    hybridPqcCount === 0 &&
    quantumSafeSymmetricCount === 0
  ) {
    return 'NO_CRYPTO_DETECTED';
  }
  if (hybridPqcCount > 0 && classicalCount === 0) {
    return 'HYBRID_PQC_READY';
  }
  if (hybridPqcCount > 0 && classicalCount > 0) {
    return 'TRANSITIONING';
  }
  if (classicalCount > 0) {
    return 'QUANTUM_VULNERABLE';
  }
  return 'SYMMETRIC_ONLY';
}

export function scanTarget(targetPath: string): ScanResult {
  const resolvedRoot = path.resolve(targetPath);
  const rootStat = fs.statSync(resolvedRoot);
  const files = collectFiles(resolvedRoot);
  const allFindings: CryptoFinding[] = [];

  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    const displayPath = rootStat.isDirectory()
      ? path.relative(resolvedRoot, file).split(path.sep).join('/')
      : path.basename(file);

    const fileFindings = scanContent(content, displayPath);
    allFindings.push(...fileFindings);
  }

  let classicalFindings = 0;
  let hybridPqcFindings = 0;
  let quantumSafeSymmetricFindings = 0;
  const uniqueAlgorithmSet = new Set<string>();

  for (const finding of allFindings) {
    uniqueAlgorithmSet.add(finding.name);
    if (finding.category === 'hybrid-pqc') {
      hybridPqcFindings += 1;
    } else if (finding.category === 'quantum-safe-symmetric') {
      quantumSafeSymmetricFindings += 1;
    } else {
      classicalFindings += 1;
    }
  }

  const summary: ScanSummary = {
    targetPath: resolvedRoot,
    filesScanned: files.length,
    totalFindings: allFindings.length,
    classicalFindings,
    hybridPqcFindings,
    quantumSafeSymmetricFindings,
    uniqueAlgorithms: Array.from(uniqueAlgorithmSet).sort(),
    readinessStatus: computeReadinessStatus(
      classicalFindings,
      hybridPqcFindings,
      quantumSafeSymmetricFindings
    )
  };

  return {
    summary,
    findings: allFindings
  };
}
