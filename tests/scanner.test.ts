import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import {
  formatReadinessSummary,
  generateCycloneDxCbom,
  type CycloneDxBom
} from '../src/cbom.js';
import { scanContent, scanTarget } from '../src/scanner.js';

describe('CBOM-MCP Static Scanner', () => {
  it('detects classical quantum-vulnerable cryptographic primitives', () => {
    const sampleSource = [
      "import crypto from 'node:crypto';",
      "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
      "const signer = crypto.createSign('SHA256'); // RSA-2048 & PKCS#1",
      "const jwtAlg = 'ECDSA'; // secp256k1 & ECDH fallback",
      "const classicalCurves = ['Ed25519', 'X25519'];"
    ].join('\n');

    const findings = scanContent(sampleSource, 'src/legacy.ts');
    const ruleIds = new Set(findings.map((f) => f.ruleId));

    assert.ok(ruleIds.has('rsa'), 'Expected RSA detection');
    assert.ok(ruleIds.has('pkcs1'), 'Expected PKCS#1 detection');
    assert.ok(ruleIds.has('ecdsa'), 'Expected ECDSA detection');
    assert.ok(ruleIds.has('ecdh'), 'Expected ECDH detection');
    assert.ok(ruleIds.has('ed25519'), 'Expected Ed25519 detection');
    assert.ok(ruleIds.has('x25519'), 'Expected X25519 detection');
    assert.ok(ruleIds.has('secp256k1'), 'Expected secp256k1 detection');
    assert.ok(ruleIds.has('node-createsign'), 'Expected createSign detection');
    assert.ok(
      ruleIds.has('node-generatekeypair'),
      'Expected generateKeyPair detection'
    );

    for (const finding of findings) {
      assert.equal(finding.category, 'classical-vulnerable');
      assert.equal(finding.nistQuantumSecurityLevel, 0);
    }
  });

  it('detects hybrid Post-Quantum Cryptography (PQC) markers', () => {
    const hybridSource = [
      "export const TLS_GROUP = 'X25519MLKEM768';",
      "export const KEM_ALG = 'ML-KEM-768';",
      "export const SIG_ALG = 'ML-DSA-65';"
    ].join('\n');

    const findings = scanContent(hybridSource, 'src/pqcTransport.ts');
    const ruleIds = new Set(findings.map((f) => f.ruleId));

    assert.ok(ruleIds.has('x25519-mlkem768'), 'Expected X25519MLKEM768 detection');
    assert.ok(ruleIds.has('ml-kem-768'), 'Expected ML-KEM-768 detection');
    assert.ok(ruleIds.has('ml-dsa-65'), 'Expected ML-DSA-65 detection');
    assert.equal(
      ruleIds.has('x25519'),
      false,
      'X25519MLKEM768 should not falsely trigger standalone X25519'
    );

    for (const finding of findings) {
      assert.equal(finding.category, 'hybrid-pqc');
      assert.equal(finding.nistQuantumSecurityLevel, 3);
    }
  });

  it('scans a directory and generates a valid CycloneDX v1.6 CBOM', () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-mcp-test-'));
    try {
      fs.writeFileSync(
        path.join(tempDir, 'server.ts'),
        [
          "const legacyKey = 'RSA-2048';",
          "const hybridTls = 'X25519MLKEM768';",
          "const hybridSig = 'ML-DSA-65';"
        ].join('\n'),
        'utf8'
      );

      const scanResult = scanTarget(tempDir);
      assert.equal(scanResult.summary.filesScanned, 1);
      assert.equal(scanResult.summary.classicalFindings, 1);
      assert.equal(scanResult.summary.hybridPqcFindings, 2);
      assert.equal(scanResult.summary.readinessStatus, 'TRANSITIONING');

      const cbom = generateCycloneDxCbom(scanResult, {
        componentName: 'test-mcp-server',
        timestamp: '2026-12-07T00:00:00.000Z',
        serialNumber: 'urn:uuid:11111111-2222-4333-8444-555555555555'
      });

      assert.equal(cbom.bomFormat, 'CycloneDX');
      assert.equal(cbom.specVersion, '1.6');
      assert.equal(cbom.version, 1);
      assert.equal(cbom.metadata.component.name, 'test-mcp-server');
      assert.equal(cbom.components.length, 3);

      for (const component of cbom.components) {
        assert.equal(component.type, 'cryptographic-asset');
        assert.ok(component.cryptoProperties.oid.length > 0);
        assert.ok(component.evidence.occurrences.length > 0);
        assert.ok(
          component.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel >= 0
        );
      }

      const summaryText = formatReadinessSummary(scanResult);
      assert.ok(summaryText.includes('TRANSITIONING'));
      assert.ok(summaryText.includes('Post-Quantum Cryptography (PQC)'));
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('validates examples/sample-mcp-cbom.cdx.json against CycloneDX v1.6 structure', () => {
    const samplePath = path.resolve('examples/sample-mcp-cbom.cdx.json');
    const raw = fs.readFileSync(samplePath, 'utf8');
    const parsed = JSON.parse(raw) as CycloneDxBom;

    assert.equal(parsed.bomFormat, 'CycloneDX');
    assert.equal(parsed.specVersion, '1.6');
    assert.ok(parsed.components.length >= 6);

    const names = new Set(parsed.components.map((c) => c.name));
    assert.ok(names.has('RSA-2048'));
    assert.ok(names.has('ECDSA-P256'));
    assert.ok(names.has('Ed25519'));
    assert.ok(names.has('X25519'));
    assert.ok(names.has('ML-KEM-768'));
    assert.ok(names.has('ML-DSA-65'));

    const mlKem = parsed.components.find((c) => c.name === 'ML-KEM-768');
    assert.ok(mlKem !== undefined);
    assert.equal(
      mlKem.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel,
      3
    );

    const rsa = parsed.components.find((c) => c.name === 'RSA-2048');
    assert.ok(rsa !== undefined);
    assert.equal(
      rsa.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel,
      0
    );
  });
});
