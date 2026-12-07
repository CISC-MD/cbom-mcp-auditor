#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { formatReadinessSummary, generateCycloneDxCbom } from './cbom.js';
import { scanTarget } from './scanner.js';

interface CliOptions {
  readonly target: string;
  readonly out?: string;
  readonly name?: string;
  readonly help: boolean;
}

function printHelp(): void {
  const helpText = [
    'CBOM-MCP Auditor — CycloneDX v1.6 CBOM & PQC Readiness CLI',
    '',
    'Usage:',
    '  cbom-mcp [--target <path>] [--out <file>] [--name <component-name>]',
    '',
    'Options:',
    '  --target <path>   File or directory to scan (default: ".")',
    '  --out <file>      Write CycloneDX v1.6 CBOM JSON to file instead of stdout',
    '  --name <name>     Override metadata.component.name in generated CBOM',
    '  -h, --help        Show this help message'
  ].join('\n');
  process.stdout.write(`${helpText}\n`);
}

function parseArgs(argv: readonly string[]): CliOptions {
  let target = '.';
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
    } else if (arg !== undefined) {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return {
    target,
    ...(out !== undefined ? { out } : {}),
    ...(name !== undefined ? { name } : {}),
    help
  };
}

function main(): void {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    printHelp();
    return;
  }

  const scanResult = scanTarget(options.target);
  const cbom = generateCycloneDxCbom(
    scanResult,
    options.name !== undefined ? { componentName: options.name } : {}
  );
  const serialized = `${JSON.stringify(cbom, null, 2)}\n`;

  if (options.out !== undefined) {
    const outPath = path.resolve(options.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, serialized, 'utf8');
    process.stdout.write(`${formatReadinessSummary(scanResult)}\n`);
    process.stdout.write(`CBOM written to: ${outPath}\n`);
  } else {
    process.stderr.write(`${formatReadinessSummary(scanResult)}\n`);
    process.stdout.write(serialized);
  }
}

try {
  main();
} catch (error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`cbom-mcp error: ${message}\n`);
  process.exitCode = 1;
}
