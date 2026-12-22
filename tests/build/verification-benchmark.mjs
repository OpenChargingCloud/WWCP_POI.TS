// Offline historical assignment benchmark. No network, private keys or live clock decisions.
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { cpus } from 'node:os';
import { performance } from 'node:perf_hooks';
import { Buffer } from 'node:buffer';
import {
    KeyStatement,
    parseJSONObject,
    parseJSON,
    parseTrustedWitnesses,
    TrustAnchor,
    TrustContext,
    VerificationBudget,
    VerificationTrace,
    verifyHistoricalMeterEvidence,
} from '../../src/index.ts';

const args = process.argv.slice(2);
if (args.length > 1 || (args.length === 1 && !/^--samples=[1-9][0-9]{0,3}$/.test(args[0])))
    throw new Error('Usage: npm run benchmark -- --samples=100');
const samples = Number(args[0]?.split('=')[1] ?? 20);
const warmup = 2;
const read = file => readFileSync(new URL('../vectors/composite/' + file, import.meta.url), 'utf8');
const manifest = JSON.parse(read('manifest.json'));
const local = JSON.parse(read('policy.json'));
const policy = {
    requirePublication: true,
    requiredWitnesses: 1,
    witnesses: parseTrustedWitnesses(parseJSON(local.historical.trustedWitnessesJSON)),
};
const anchor = TrustAnchor.parse(local.trustAnchor);
const options = { at: manifest.evaluatedAt, trustedIdentityKeyIds: local.trustedIdentityKeyIds };
const [first, last] = manifest.measurementTimes.map(Date.parse);

function distribution(values) {
    const ordered = [...values].sort((a, b) => a - b);
    const rank = q => ordered[Math.ceil(ordered.length * q) - 1];
    const mid = Math.floor(values.length / 2);
    return {
        median: values.length % 2 ? ordered[mid] : (ordered[mid - 1] + ordered[mid]) / 2,
        p95: rank(0.95),
        p99: rank(0.99),
        max: ordered.at(-1),
    };
}

function benchmark(vector, readings, copies, collect = true, limited = true) {
    const text = read(vector.file);
    if (createHash('sha256').update(text).digest('hex') !== vector.sha256) throw new Error('Fixture digest mismatch');
    const request = {
        evseId: 'DE*POI*E1*1',
        meterSerialNumber: 'CHARGY-POI-METER-001',
        meterId: 'DE*POI*M1',
        keyFormat: 'spki-der',
        signatureMethod: 'OCMF',
        keyAlgorithm: vector.algorithm,
        keyId: vector.canonicalId,
        measurementTimes: Array.from({ length: readings }, (_, i) =>
            readings === 1 ? first : first + Math.round(((last - first) * i) / (readings - 1)),
        ),
    };
    const elapsed = [];
    const heapDeltas = [];
    let counters;
    let traceBytes;
    for (let i = -warmup; i < samples; i++) {
        const trace = collect ? new VerificationTrace() : undefined;
        const budget = limited ? new VerificationBudget() : undefined;
        const verify = () => {
            const poi = parseJSONObject(text).poiEvidence;
            const current = TrustContext.create(
                anchor,
                KeyStatement.parse(poi.bootstrap.keyStatement.keyStatement),
                options,
                trace,
            );
            const history = poi.historicalEvidence;
            // Repeated signed versions exercise selection without asserting a new commit or a new signature.
            if (copies !== 1) history.versions = Array.from({ length: copies }, () => history.versions[0]);
            return verifyHistoricalMeterEvidence(current, history, request, policy, trace);
        };
        const before = process.memoryUsage().heapUsed;
        const start = performance.now();
        const result = budget ? budget.run(verify) : verify();
        const ms = performance.now() - start;
        const delta = process.memoryUsage().heapUsed - before;
        if (
            result.bindings.length !== readings ||
            result.bindings.some(b => b.key.canonicalId !== vector.canonicalId) ||
            result.versions.length !== 1 ||
            result.versions[0].publication !== 'witnessed-checkpoint'
        )
            throw new Error('Unexpected assignment in ' + vector.file);
        if (i < 0) continue;
        elapsed.push(ms);
        heapDeltas.push(delta);
        const size = trace ? Buffer.byteLength(JSON.stringify(trace)) : 0;
        const usage = budget?.usage;
        if (usage) {
            const counts = { ...usage };
            delete counts.elapsedMs;
            if (counters && JSON.stringify(counters) !== JSON.stringify(counts)) throw new Error('Unstable work counts');
            counters = counts;
        }
        if (traceBytes !== undefined && traceBytes !== size) throw new Error('Trace size changed');
        traceBytes = size;
    }
    return {
        algorithm: vector.algorithm,
        fixtureSHA256: vector.sha256,
        fixtureBytes: Buffer.byteLength(text),
        readings,
        versionCopies: copies,
        trace: collect,
        budget: limited,
        traceBytes,
        counters,
        milliseconds: distribution(elapsed),
        heapDeltaBytes: distribution(heapDeltas),
    };
}

const cases = manifest.vectors.map(vector => benchmark(vector, 2, 1));
const representative = manifest.vectors.find(v => v.algorithm === 'MLDSA65-ECDSA-P384-SHA512');
cases.push(
    benchmark(representative, 1, 1),
    benchmark(representative, 8, 1),
    benchmark(representative, 2, 4),
    benchmark(representative, 2, 1, false),
    benchmark(representative, 2, 1, true, false),
);
const report = {
    version: 1,
    node: process.version,
    platform: process.platform,
    architecture: process.arch,
    cpu: cpus()[0]?.model,
    samples,
    warmup,
    processMaxRssKiB: process.resourceUsage().maxRSS,
    cases,
};
const dir = new URL('../../artifacts/', import.meta.url);
mkdirSync(dir, { recursive: true });
const output = process.env.WWCP_BENCHMARK_OUTPUT ?? new URL('verification-benchmark.json', dir);
writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
console.table(
    cases.map(item => ({
        algorithm: item.algorithm,
        readings: item.readings,
        copies: item.versionCopies,
        trace: item.trace,
        budget: item.budget,
        medianMs: item.milliseconds.median.toFixed(2),
        p95Ms: item.milliseconds.p95.toFixed(2),
        p99Ms: item.milliseconds.p99.toFixed(2),
        signatures: item.counters?.signatureVerifications,
        hashes: item.counters?.hashes,
        traceBytes: item.traceBytes,
    })),
);
console.log('Full measurements in ' + output);
