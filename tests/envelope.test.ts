import * as assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { generateCycloneDxCbom, type CycloneDxBom } from '../src/cbom.js';
import {
  N2N_FLAGS,
  N2N_GCM_TAG_BYTES,
  N2N_HEADER_BYTES,
  N2N_PROFILE_ID,
  N2N_RFC001_PROFILE_SPECS,
  N2N_RFC001_VERSION,
  formatEnvelopeSummary,
  inspectN2nEnvelope
} from '../src/envelope.js';

interface MockFrameParams {
  readonly version?: number;
  readonly profile: number;
  readonly flags: number;
  readonly reserved?: number;
  readonly direction?: number;
  readonly seq?: bigint;
  readonly timestampMs?: number;
  readonly kemCtLen: number;
  readonly sigLen: number;
  readonly plaintextPayloadBytes?: number;
}

function buildMockRfc001Frame(params: MockFrameParams): Uint8Array {
  const plaintextBytes = params.plaintextPayloadBytes ?? 64;
  const payloadLen = plaintextBytes + params.sigLen + N2N_GCM_TAG_BYTES;
  const totalLen = N2N_HEADER_BYTES + params.kemCtLen + payloadLen;
  const frame = new Uint8Array(totalLen);
  const view = new DataView(frame.buffer);

  frame[0] = params.version ?? N2N_RFC001_VERSION;
  frame[1] = params.profile;
  frame[2] = params.flags;
  frame[3] = params.reserved ?? 0x00;

  // 16-byte session_id
  for (let i = 0; i < 16; i++) {
    frame[4 + i] = i + 1;
  }

  // 12-byte nonce: dir (1B) || salt (3B) || seq (8B BE)
  frame[20] = params.direction ?? 0x01;
  frame[21] = 0xaa;
  frame[22] = 0xbb;
  frame[23] = 0xcc;
  view.setBigUint64(24, params.seq ?? 42n, false);

  // 8-byte timestamp_ms
  view.setBigUint64(32, BigInt(params.timestampMs ?? 1799366400000), false);

  // 4-byte payload_len, 2-byte kem_ct_len, 2-byte sig_len
  view.setUint32(40, payloadLen, false);
  view.setUint16(44, params.kemCtLen, false);
  view.setUint16(46, params.sigLen, false);

  return frame;
}

describe('RFC-001 48-Byte N2N Binary Envelope Inspector', () => {
  it('validates a full-handshake RFC-001 Profile 0x02 Hybrid PQC frame', () => {
    const spec = N2N_RFC001_PROFILE_SPECS[N2N_PROFILE_ID.HYBRID_PQC];
    const frame = buildMockRfc001Frame({
      profile: N2N_PROFILE_ID.HYBRID_PQC,
      flags: N2N_FLAGS.NONE,
      kemCtLen: spec.kemCiphertextBytes, // 1120 B
      sigLen: spec.signatureBytes, // 3373 B
      plaintextPayloadBytes: 128
    });

    assert.equal(frame.length, 4557 + 128);

    const inspection = inspectN2nEnvelope(frame, 'rpc-handshake.bin');
    assert.equal(inspection.valid, true);
    assert.deepEqual(inspection.issues, []);
    assert.equal(inspection.version, 0x02);
    assert.equal(inspection.profileId, 0x02);
    assert.equal(inspection.profileHex, '0x02');
    assert.equal(inspection.kemCtLen, 1120);
    assert.equal(inspection.sigLen, 3373);
    assert.equal(inspection.direction, 'tx');
    assert.equal(inspection.sequenceNumber, 42n);
    assert.equal(inspection.frameMode, 'full-handshake');
    assert.equal(inspection.readinessStatus, 'HYBRID_PQC_READY');

    const cbom = generateCycloneDxCbom(inspection.scanResult, {
      componentName: 'n2n-pqc-rpc-frame'
    });
    assert.equal(cbom.bomFormat, 'CycloneDX');
    assert.equal(cbom.specVersion, '1.6');

    const names = new Set(cbom.components.map((c) => c.name));
    assert.ok(names.has('ML-KEM-768'));
    assert.ok(names.has('ML-DSA-65'));
    assert.ok(names.has('AES-256-GCM'));
    assert.ok(names.has('HKDF-SHA3-256'));

    const summary = formatEnvelopeSummary(inspection);
    assert.ok(summary.includes('0x02 (Hybrid PQC)'));
    assert.ok(summary.includes('kem_ct=1120 sig=3373'));
    assert.ok(summary.includes('HYBRID_PQC_READY'));
  });

  it('validates Profile 0x02 resumed session-ticket and symmetric-only frames', () => {
    const resumedAttested = buildMockRfc001Frame({
      profile: N2N_PROFILE_ID.HYBRID_PQC,
      flags: N2N_FLAGS.SESSION_TICKET,
      direction: 0x02,
      seq: 7n,
      kemCtLen: 0,
      sigLen: 3373,
      plaintextPayloadBytes: 64
    });

    const attestedRes = inspectN2nEnvelope(resumedAttested, 'resumed-sig.bin');
    assert.equal(attestedRes.valid, true);
    assert.equal(attestedRes.direction, 'rx');
    assert.equal(attestedRes.sequenceNumber, 7n);
    assert.equal(attestedRes.frameMode, 'resumed-attested');
    assert.equal(attestedRes.readinessStatus, 'HYBRID_PQC_READY');

    const resumedSymmetric = buildMockRfc001Frame({
      profile: N2N_PROFILE_ID.HYBRID_PQC,
      flags: N2N_FLAGS.SESSION_TICKET | N2N_FLAGS.CBOR_PAYLOAD,
      kemCtLen: 0,
      sigLen: 0,
      plaintextPayloadBytes: 32
    });

    const symmRes = inspectN2nEnvelope(resumedSymmetric, 'resumed-symm.bin');
    assert.equal(symmRes.valid, true);
    assert.equal(symmRes.flags.cborPayload, true);
    assert.equal(symmRes.frameMode, 'resumed-symmetric');
    assert.equal(symmRes.totalFrameBytes, 48 + 32 + 16);
  });

  it('flags RFC-001 Profile 0x01 classical baseline frames as QUANTUM_VULNERABLE', () => {
    const frame = buildMockRfc001Frame({
      profile: N2N_PROFILE_ID.CLASSICAL,
      flags: N2N_FLAGS.NONE,
      kemCtLen: 32,
      sigLen: 64,
      plaintextPayloadBytes: 64
    });

    assert.equal(frame.length, 160 + 64);

    const inspection = inspectN2nEnvelope(frame, 'classical.bin');
    assert.equal(inspection.valid, true);
    assert.equal(inspection.profileHex, '0x01');
    assert.equal(inspection.readinessStatus, 'QUANTUM_VULNERABLE');

    const names = new Set(
      inspection.scanResult.findings.map((finding) => finding.name)
    );
    assert.ok(names.has('X25519'));
    assert.ok(names.has('Ed25519'));
    assert.ok(names.has('AES-256-GCM'));
    assert.ok(names.has('HKDF-SHA3-256'));
  });

  it('rejects truncated, wrong-version, and mismatched-length envelopes', () => {
    const truncated = inspectN2nEnvelope(new Uint8Array(32), 'short.bin');
    assert.equal(truncated.valid, false);
    assert.equal(truncated.readinessStatus, 'INVALID');
    assert.ok(truncated.issues.some((i) => i.includes('smaller than minimum')));

    const badFrame = buildMockRfc001Frame({
      version: 0x01,
      profile: N2N_PROFILE_ID.HYBRID_PQC,
      flags: N2N_FLAGS.NONE,
      reserved: 0xff,
      kemCtLen: 32, // wrong for 0x02 (expected 1120)
      sigLen: 64 // wrong for 0x02 (expected 3373)
    });

    const invalid = inspectN2nEnvelope(badFrame, 'bad.bin');
    assert.equal(invalid.valid, false);
    assert.equal(invalid.readinessStatus, 'INVALID');
    assert.ok(invalid.issues.some((i) => i.includes('Unsupported RFC-001 version')));
    assert.ok(invalid.issues.some((i) => i.includes('Non-zero reserved')));
    assert.ok(invalid.issues.some((i) => i.includes('kem_ct_len=1120')));
    assert.ok(invalid.issues.some((i) => i.includes('sig_len=3373')));
  });

  it('supports CLI --envelope inspection and emits CycloneDX v1.6 JSON', () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-mcp-cli-'));
    try {
      const framePath = path.join(tempDir, 'profile02.bin');
      const outPath = path.join(tempDir, 'envelope.cdx.json');
      const frame = buildMockRfc001Frame({
        profile: N2N_PROFILE_ID.HYBRID_PQC,
        flags: N2N_FLAGS.NONE,
        kemCtLen: 1120,
        sigLen: 3373,
        plaintextPayloadBytes: 48
      });
      fs.writeFileSync(framePath, frame);

      const cliPath = path.resolve('dist-tests/src/cli.js');
      const stdout = execFileSync(
        process.execPath,
        [cliPath, '--envelope', framePath, '--out', outPath, '--name', 'live-rpc'],
        { encoding: 'utf8' }
      );

      assert.ok(stdout.includes('0x02 (Hybrid PQC)'));
      assert.ok(stdout.includes('HYBRID_PQC_READY'));

      const parsed = JSON.parse(fs.readFileSync(outPath, 'utf8')) as CycloneDxBom;
      assert.equal(parsed.bomFormat, 'CycloneDX');
      assert.equal(parsed.specVersion, '1.6');
      assert.equal(parsed.metadata.component.name, 'live-rpc');
      assert.ok(parsed.components.some((c) => c.name === 'ML-KEM-768'));
      assert.ok(parsed.components.some((c) => c.name === 'ML-DSA-65'));
      assert.ok(parsed.components.some((c) => c.name === 'AES-256-GCM'));
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
