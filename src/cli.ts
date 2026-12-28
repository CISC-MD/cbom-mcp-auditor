#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { formatReadinessSummary, generateCycloneDxCbom } from './cbom.js';
import { formatEnvelopeSummary, inspectN2nEnvelope } from './envelope.js';
import { scanTarget } from './scanner.js';

interface CliOptions {
  readonly target: string;
  readonly targetExplicit: boolean;
  readonly envelope?: string;
  readonly out?: string;
  readonly name?: string;
  readonly help: boolean;
}

function printHelp(): void {
  const helpText = [
    'CBOM-MCP Auditor — CycloneDX v1.6 CBOM & PQC Readiness CLI',
    '',
    'Usage:',
    '  node dist/cli.js [--target <path>] [--out <file>] [--name <component-name>]',
    '  node dist/cli.js --envelope <file> [--out <file>] [--name <component-name>]',
    '',
    'Options:',
    '  --target <path>    File or directory to scan (default: ".")',
    '  --envelope <file>  Inspect a binary N2N RFC-001 envelope (48-byte header)',
    '  --out <file>       Write CycloneDX v1.6 CBOM JSON to file instead of stdout',
    '  --name <name>      Override metadata.component.name in generated CBOM',
    '  -h, --help         Show this help message'
  ].join('\n');
  process.stdout.write(`${helpText}\n`);
}

function parseArgs(argv: readonly string[]): CliOptions {
  let target = '.';
  let targetExplicit = false;
  let envelope: string | undefined;
  let out: string | undefined;
  let name: string | undefined;
  let help = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      help = true;
    } else if (arg === '--target') {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new Error('Missing value for --target');
      }
      target = value;
      targetExplicit = true;
      i += 1;
    } else if (arg === '--envelope') {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new Error('Missing value for --envelope');
      }
      envelope = value;
      i += 1;
    } else if (arg === '--out') {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new Error('Missing value for --out');
      }
      out = value;
      i += 1;
    } else if (arg === '--name') {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('-')) {
        throw new Error('Missing value for --name');
      }
      name = value;
      i += 1;
    } else if (arg !== undefined && !arg.startsWith('-')) {
      target = arg;
      targetExplicit = true;
    } else if (arg !== undefined) {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (envelope !== undefined && targetExplicit) {
    throw new Error('Cannot combine --target and --envelope');
  }

  return {
    target,
    targetExplicit,
    ...(envelope !== undefined ? { envelope } : {}),
    ...(out !== undefined ? { out } : {}),
    ...(name !== undefined ? { name } : {}),
    help
  };
}

function writeOutput(
  summaryText: string,
  serializedCbom: string,
  outFile?: string
): void {
  if (outFile !== undefined) {
    const outPath = path.resolve(outFile);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, serializedCbom, 'utf8');
    process.stdout.write(`${summaryText}\n`);
    process.stdout.write(`CBOM written to: ${outPath}\n`);
  } else {
    process.stderr.write(`${summaryText}\n`);
    process.stdout.write(serializedCbom);
  }
}

function main(): void {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    printHelp();
    return;
  }

  if (options.envelope !== undefined) {
    const envelopePath = path.resolve(options.envelope);
    const frameBytes = new Uint8Array(fs.readFileSync(envelopePath));
    const inspection = inspectN2nEnvelope(
      frameBytes,
      path.basename(envelopePath)
    );
    const cbom = generateCycloneDxCbom(
      inspection.scanResult,
      options.name !== undefined ? { componentName: options.name } : {}
    );
    const serialized = `${JSON.stringify(cbom, null, 2)}\n`;
    writeOutput(formatEnvelopeSummary(inspection), serialized, options.out);
    if (!inspection.valid) {
      process.exitCode = 1;
    }
    return;
  }

  const scanResult = scanTarget(options.target);
  const cbom = generateCycloneDxCbom(
    scanResult,
    options.name !== undefined ? { componentName: options.name } : {}
  );
  const serialized = `${JSON.stringify(cbom, null, 2)}\n`;
  writeOutput(formatReadinessSummary(scanResult), serialized, options.out);
}

try {
  main();
} catch (error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`cbom-mcp error: ${message}\n`);
  process.exitCode = 1;
}
