import * as crypto from 'node:crypto';
import * as path from 'node:path';
import type { CryptoFinding, ScanResult } from './scanner.js';

export interface CycloneDxExternalReference {
  readonly type: string;
  readonly url: string;
}

export interface CycloneDxProperty {
  readonly name: string;
  readonly value: string;
}

export interface CycloneDxOccurrence {
  readonly location: string;
  readonly line: number;
  readonly additionalContext: string;
}

export interface CycloneDxEvidence {
  readonly occurrences: readonly CycloneDxOccurrence[];
}

export interface CycloneDxAlgorithmProperties {
  readonly primitive: string;
  readonly parameterSetIdentifier?: string;
  readonly curve?: string;
  readonly mode?: string;
  readonly executionEnvironment: string;
  readonly cryptoFunctions: readonly string[];
  readonly classicalSecurityLevel: number;
  readonly nistQuantumSecurityLevel: number;
}

export interface CycloneDxCryptoProperties {
  readonly assetType: 'algorithm' | 'protocol';
  readonly oid: string;
  readonly algorithmProperties: CycloneDxAlgorithmProperties;
}

export interface CycloneDxCryptoComponent {
  readonly type: 'cryptographic-asset';
  readonly 'bom-ref': string;
  readonly name: string;
  readonly description: string;
  readonly cryptoProperties: CycloneDxCryptoProperties;
  readonly evidence: CycloneDxEvidence;
  readonly properties: readonly CycloneDxProperty[];
}

export interface CycloneDxToolComponent {
  readonly type: 'application';
  readonly 'bom-ref': string;
  readonly name: string;
  readonly version: string;
  readonly publisher: string;
  readonly externalReferences: readonly CycloneDxExternalReference[];
}

export interface CycloneDxRootComponent {
  readonly type: 'application';
  readonly 'bom-ref': string;
  readonly name: string;
  readonly version: string;
}

export interface CycloneDxDependency {
  readonly ref: string;
  readonly dependsOn: readonly string[];
}

export interface CycloneDxBom {
  readonly $schema: string;
  readonly bomFormat: 'CycloneDX';
  readonly specVersion: '1.6';
  readonly serialNumber: string;
  readonly version: number;
  readonly metadata: {
    readonly timestamp: string;
    readonly tools: {
      readonly components: readonly CycloneDxToolComponent[];
    };
    readonly component: CycloneDxRootComponent;
  };
  readonly components: readonly CycloneDxCryptoComponent[];
  readonly dependencies: readonly CycloneDxDependency[];
}

export interface CbomGenerationOptions {
  readonly componentName?: string;
  readonly componentVersion?: string;
  readonly timestamp?: string;
  readonly serialNumber?: string;
}

export function generateCycloneDxCbom(
  scanResult: ScanResult,
  options: CbomGenerationOptions = {}
): CycloneDxBom {
  const rootName =
    options.componentName ?? path.basename(scanResult.summary.targetPath);
  const rootRef = `app-${rootName.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}`;
  const serialNumber = options.serialNumber ?? `urn:uuid:${crypto.randomUUID()}`;
  const timestamp = options.timestamp ?? new Date().toISOString();

  const grouped = new Map<string, CryptoFinding[]>();
  for (const finding of scanResult.findings) {
    const existing = grouped.get(finding.ruleId);
    if (existing !== undefined) {
      existing.push(finding);
    } else {
      grouped.set(finding.ruleId, [finding]);
    }
  }

  const components: CycloneDxCryptoComponent[] = [];
  const componentRefs: string[] = [];

  for (const [ruleId, findings] of grouped.entries()) {
    const primary = findings[0];
    if (primary === undefined) {
      continue;
    }

    const bomRef = `crypto-asset-${ruleId}`;
    componentRefs.push(bomRef);

    const pqcStatus =
      primary.category === 'hybrid-pqc'
        ? 'hybrid-pqc-ready'
        : primary.category === 'quantum-safe-symmetric'
          ? 'quantum-safe-symmetric'
          : 'quantum-vulnerable';

    const occurrences: CycloneDxOccurrence[] = findings.map((item) => ({
      location: item.file,
      line: item.line,
      additionalContext: item.snippet
    }));

    const algorithmProperties: CycloneDxAlgorithmProperties = {
      primitive: primary.primitive,
      ...(primary.parameterSetIdentifier !== undefined
        ? { parameterSetIdentifier: primary.parameterSetIdentifier }
        : {}),
      ...(primary.curve !== undefined ? { curve: primary.curve } : {}),
      ...(primary.mode !== undefined ? { mode: primary.mode } : {}),
      executionEnvironment: 'software-plain-ram',
      cryptoFunctions: primary.cryptoFunctions,
      classicalSecurityLevel: primary.classicalSecurityLevel,
      nistQuantumSecurityLevel: primary.nistQuantumSecurityLevel
    };

    const description =
      primary.category === 'hybrid-pqc'
        ? `Detected hybrid Post-Quantum Cryptography (PQC) primitive ${primary.name} (${occurrences.length} occurrence(s)).`
        : primary.category === 'quantum-safe-symmetric'
          ? `Detected quantum-resistant symmetric primitive ${primary.name} (${occurrences.length} occurrence(s)).`
          : `Detected classical quantum-vulnerable primitive ${primary.name} (${occurrences.length} occurrence(s)).`;

    components.push({
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: primary.name,
      description,
      cryptoProperties: {
        assetType: primary.assetType,
        oid: primary.oid,
        algorithmProperties
      },
      evidence: {
        occurrences
      },
      properties: [
        { name: 'cbom-mcp:pqc-status', value: pqcStatus },
        { name: 'cbom-mcp:remediation', value: primary.remediation }
      ]
    });
  }

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            'bom-ref': 'tool-cbom-mcp-auditor-0.1.0',
            name: 'cbom-mcp-auditor',
            version: '0.1.0',
            publisher: 'I.P. CISC',
            externalReferences: [
              { type: 'website', url: 'https://n2n.md' },
              { type: 'documentation', url: 'https://n2n.md/pqc' },
              { type: 'vcs', url: 'https://github.com/CISC-MD/cbom-mcp-auditor' }
            ]
          }
        ]
      },
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: rootName,
        version: options.componentVersion ?? '0.0.0'
      }
    },
    components,
    dependencies: [
      {
        ref: rootRef,
        dependsOn: componentRefs
      }
    ]
  };
}

export function formatReadinessSummary(scanResult: ScanResult): string {
  const { summary } = scanResult;
  const algorithms =
    summary.uniqueAlgorithms.length > 0
      ? summary.uniqueAlgorithms.join(', ')
      : 'none';

  return [
    '=== CBOM-MCP Post-Quantum Cryptography (PQC) Readiness Summary ===',
    `Target:               ${summary.targetPath}`,
    `Files scanned:        ${summary.filesScanned}`,
    `Classical vulnerable: ${summary.classicalFindings}`,
    `Hybrid PQC markers:   ${summary.hybridPqcFindings}`,
    `Quantum-safe symm.:   ${summary.quantumSafeSymmetricFindings}`,
    `Detected primitives:  ${algorithms}`,
    `Readiness status:     ${summary.readinessStatus}`
  ].join('\n');
}
