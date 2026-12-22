/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP POI TS <https://github.com/OpenChargingCloud/WWCP_POI.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { requireObject } from '../common.ts';
import { fromBase64, toBase64, utf8 } from '../encoding/text.ts';
import { check, POIError } from '../errors.ts';
import { decodeJSONBytes, parseJSONBytes } from '../json/parse.ts';
import { get, type JSONValue } from '../json/value.ts';
import { RoamingNetwork } from '../network/roamingNetwork.ts';
import { TIME_ZONE_DATABASE_VERSION } from '../network/timeZoneData.ts';
import { KeyStatement } from '../proofs/keyStatement.ts';
import { TrustAnchor } from '../proofs/trustAnchor.ts';
import { TrustContext } from '../proofs/trustContext.ts';
import { VerificationBudget } from '../verificationBudget.ts';
import { VerificationTrace } from '../verificationTrace.ts';
import { parseTrustedWitnesses, type TrustedWitness } from '../verifier/checkpoints.ts';
import { parseEvidence, verifyEvidence } from '../verifier/evidence.ts';
import { verifyHistoricalMeterEvidence } from '../verifier/historicalMeasurements.ts';
import { verifyQIDigitalBundle } from '../verifier/qiDigital.ts';
import {
    MAX_EVIDENCE_BYTES,
    REPORT_SOFTWARE,
    REPORT_VERSION,
    type ReportEvidence,
    type ReportFinding,
    type ReportInput,
    type ReportOptions,
    type ReplayOptions,
    type ReportRole,
    type VerificationReport,
    type VerificationReportPlan,
} from './model.ts';
import {
    checkRoles,
    configurationDigest,
    demand,
    digest,
    fingerprint,
    inputsDigest,
    localPlan,
    replayFingerprint,
    role,
    timeBasis,
    validateReport,
} from './schema.ts';

const fresh = new WeakSet<VerificationReport>();

export function isFreshReport(report: VerificationReport): boolean {
    return fresh.has(report);
}

function pin(actual: string, expected: string): void {
    if (actual !== expected) throw new POIError('Evidence differs from local trust pin', { code: 'TRUST_MISMATCH' });
}

/** Capture the exact bytes before any caller clock, abort hook or verifier runs. */
function capture(inputs: readonly ReportInput[], full: boolean): { sources: ReportInput[]; evidence: ReportEvidence[] } {
    demand(Array.isArray(inputs) && inputs.length <= 1024, 'input count');
    const evidence: ReportEvidence[] = [];
    let total = 0;
    const sources = inputs.map(({ role: kind, bytes, source, receivedAt }: ReportInput) => {
        demand(role(kind) && bytes instanceof Uint8Array, 'input');
        total += bytes.byteLength;
        demand(total <= MAX_EVIDENCE_BYTES, 'aggregate input size');
        const copy = new Uint8Array(bytes);
        evidence.push({
            role: kind,
            byteLength: copy.length,
            sha256: digest(copy),
            ...(source === undefined ? {} : { source }),
            ...(receivedAt === undefined ? {} : { receivedAt }),
            ...(full ? { base64: toBase64(copy) } : {}),
        });
        return { role: kind, bytes: copy };
    });
    return { sources, evidence };
}

function execute(plan: VerificationReportPlan, sources: readonly ReportInput[], trace: VerificationTrace): ReportFinding {
    const bytes = (kind: ReportRole): Uint8Array => {
        const input = sources.find(item => item.role === kind);
        demand(input !== undefined, 'missing ' + kind);
        return input.bytes;
    };
    const json = (kind: ReportRole): JSONValue => parseJSONBytes(bytes(kind));
    const at = plan.evaluatedAt;
    const profile = plan.profile;
    if (profile !== 'session-evidence')
        pin(digest(bytes(sources[0]?.role === 'network' ? 'network' : 'trust-anchor')), plan.authoritySha256);

    if (plan.profile === 'qi-bundle') {
        const authority =
            sources[0]?.role === 'network'
                ? { network: RoamingNetwork.parse(json('network')) }
                : { trust: decodeJSONBytes(bytes('trust-anchor')), stationProof: json('station-proof') };
        const result = verifyQIDigitalBundle(
            {
                ...authority,
                ...plan.target,
                policy: plan.policy,
                at,
                documents: sources.filter(item => item.role === 'document').map(item => parseJSONBytes(item.bytes)),
                xmlDocuments: sources.filter(item => item.role === 'ptb-xml').map(item => decodeJSONBytes(item.bytes)),
            },
            trace,
        );
        return {
            profile: plan.profile,
            complianceLevel: result.complianceLevel,
            ...(result.validUntil === undefined ? {} : { validUntil: result.validUntil }),
        };
    }

    let witnesses: TrustedWitness[] = [];
    if (plan.policy.witnessesSha256 !== undefined) {
        pin(digest(bytes('witnesses')), plan.policy.witnessesSha256);
        witnesses = parseTrustedWitnesses(json('witnesses'));
    }
    const requiredWitnesses = plan.policy.requiredWitnesses ?? 0;
    if (plan.profile === 'session-evidence') {
        const evidence = parseEvidence(json('session-evidence'));
        pin(digest(utf8(evidence.trustAnchor)), plan.authoritySha256);
        if (evidence.evseId !== plan.target.evseId)
            throw new POIError('Wrong session EVSE', { code: 'STATION_SELECTION_INVALID' });
        const result = verifyEvidence(evidence, { witnesses, requiredWitnesses }, trace);
        return {
            profile: plan.profile,
            commitId: result.station.commitId,
            chargingStarted: result.station.verification.at,
            checkpoints: result.checkpoints.length,
        };
    }

    let statement: JSONValue | undefined;
    let historical: JSONValue | undefined;
    if (sources[1]?.role === 'session') {
        const session = requireObject(json('session'), 'A charging session');
        const poi = requireObject(get(session, 'poiEvidence'), 'POI evidence');
        const bootstrap = requireObject(get(poi, 'bootstrap'), 'POI bootstrap');
        statement = get(requireObject(get(bootstrap, 'keyStatement'), 'Statement wrapper'), 'keyStatement');
        historical = get(poi, 'historicalEvidence');
    } else {
        statement = json('key-statement');
        historical = json('historical-evidence');
    }
    const context = TrustContext.create(
        TrustAnchor.parse(decodeJSONBytes(bytes('trust-anchor'))),
        KeyStatement.parse(statement),
        {
            trustedIdentityKeyIds: plan.policy.trustedIdentityKeyIds,
            at,
        },
        trace,
    );
    const result = verifyHistoricalMeterEvidence(
        context,
        historical ?? null,
        plan.target,
        {
            witnesses,
            requiredWitnesses,
            requirePublication: plan.policy.requirePublication,
            revocations: plan.policy.revocations,
        },
        trace,
    );
    return {
        profile: plan.profile,
        keyIds: result.bindings.map(binding => binding.key.canonicalId),
        keyAlgorithms: result.bindings.map(binding => binding.key.algorithm),
        publicationRequired: result.checkpointPolicy.required,
        independentTime: result.independentTime,
        latestVersion: result.latestVersion,
    };
}

/** Run a built-in verifier. No caller-supplied verdict, trace or imported result can be signed. */
export function createVerificationReport(
    request: VerificationReportPlan,
    inputs: readonly ReportInput[],
    options: ReportOptions = {},
): VerificationReport {
    const plan = localPlan(request);
    const evidence = options.evidence ?? 'digests';
    demand(['digests', 'full'].includes(evidence), 'evidence mode');
    const captured = capture(inputs, evidence === 'full');
    checkRoles(
        plan.profile,
        captured.sources.map(item => item.role),
        'witnessesSha256' in plan.policy,
    );
    const budget = new VerificationBudget({ limits: plan.limits, signal: options.signal, clock: options.clock });
    const trace = new VerificationTrace();
    const configuration = {
        profile: plan.profile,
        evaluatedAt: plan.evaluatedAt,
        timeBasis: timeBasis[plan.profile],
        timeZoneDatabase: TIME_ZONE_DATABASE_VERSION,
        authoritySha256: plan.authoritySha256,
        policy: plan.policy,
        targetSha256: fingerprint(plan.target),
        limits: budget.limits,
    };
    const result = check(() => budget.run(() => execute(plan, captured.sources, trace)));
    const createdAt = (options.now ?? Date.now)();
    demand(Number.isSafeInteger(createdAt), 'creation time');
    const report = validateReport({
        version: REPORT_VERSION,
        software: REPORT_SOFTWARE,
        createdAt,
        ...configuration,
        configurationSha256: configurationDigest(configuration),
        evidence,
        inputsSha256: inputsDigest(captured.evidence),
        inputs: captured.evidence,
        ...(evidence === 'full' ? { target: plan.target } : {}),
        decision: result.ok
            ? { result: 'valid', finding: result.value }
            : { result: result.incomplete === true ? 'incomplete' : 'invalid', reasonCode: result.reasonCode },
        // Omit absent optional trace fields just as the version 1 trace writer does.
        steps: JSON.parse(JSON.stringify(trace.steps)) as unknown,
        algorithms: budget.algorithms,
        usage: { ...budget.usage, elapsedMs: Math.floor(budget.usage.elapsedMs) },
    });
    fresh.add(report);
    return report;
}

/**
 * Re-evaluate the exact sources under independent local trust. A reproduced refusal is still a refusal. By default the
 * replay must equal the original but for its creation time and elapsed runtime; `{ match: 'findings' }` compares only
 * inputs, configuration and decision, e.g. for the report of an earlier version or of other software.
 */
export function replayVerificationReport(
    original: VerificationReport,
    request: VerificationReportPlan,
    detached?: readonly ReportInput[],
    options: ReplayOptions = {},
): VerificationReport {
    const { match = 'exact', ...run } = options;
    demand(['exact', 'findings'].includes(match), 'replay match');
    const expected = validateReport(original);
    const inputs =
        detached ??
        expected.inputs.map(({ base64, role, source, receivedAt }) => {
            demand(base64 !== undefined, 'detached evidence required');
            return { bytes: fromBase64(base64), role, source, receivedAt };
        });
    const actual = createVerificationReport(request, inputs, { ...run, evidence: expected.evidence });
    // The creation time and a runtime measurement are authenticated in the original but are no replay invariants.
    if (replayFingerprint(actual, match) !== replayFingerprint(expected, match)) {
        if (actual.decision.result === 'incomplete')
            throw new POIError('Replay interrupted', { code: actual.decision.reasonCode });
        throw new POIError('The verification report was not reproduced', { code: 'REPORT_MISMATCH' });
    }
    return actual;
}
