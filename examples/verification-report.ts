// Run from the checkout. The QA digest is an independent fixture pin, never read from the report.
import { readFileSync } from 'node:fs';
import { CoseKey } from '@vanaheimr/cose';
import {
    createVerificationReport,
    decodeVerificationReportMcbor,
    encodeVerificationReportToMcbor,
    parseVerificationReport,
    replayVerificationReport,
    serializeVerificationReport,
    verifyVerificationReportCose,
    type VerificationReport,
} from '../src/index.ts';

const fixture = (name: string): Uint8Array =>
    readFileSync(new URL('../tests/vectors/csharp-9634070/published/' + name, import.meta.url));
const plan = {
    profile: 'qi-bundle',
    evaluatedAt: Date.parse('2026-12-20T20:12:45Z'),
    authoritySha256: '9fe56fdfd76a293e157731ce609e7f43059c345f69b7a60094558e2f44a483e7',
    target: { evseId: 'DE*GEF*E2*1' },
    policy: {},
} as const;
const inputs = [
    { role: 'network', bytes: fixture('QA.json') },
    { role: 'ptb-xml', bytes: fixture('EM-LAB-DCC-2026-0815.xml') },
] as const;

const [mode, file, pin] = process.argv.slice(2);
function load(path: string): VerificationReport {
    switch (mode) {
        case '--json':
            return parseVerificationReport(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readFileSync(path)));
        case '--mcbor':
            return decodeVerificationReportMcbor(readFileSync(path));
        case '--cose': {
            if (pin === undefined) throw new Error('Supply an independent public COSE key');
            return verifyVerificationReportCose(readFileSync(path), CoseKey.parse(readFileSync(pin))).report;
        }
        default:
            throw new Error('Expected --json, --mcbor or --cose');
    }
}

if (mode !== undefined && file === undefined) throw new Error('Missing report path');
const report = file === undefined ? createVerificationReport(plan, inputs) : replayVerificationReport(load(file), plan, inputs);
const restored = decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report));
if (restored.decision.result !== 'valid') throw new Error(restored.decision.reasonCode);
process.stdout.write(serializeVerificationReport(restored));
