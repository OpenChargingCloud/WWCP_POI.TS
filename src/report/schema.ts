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

import { hash } from '../crypto/hash.ts';
import { fromBase64, isLowerHex, toHex, utf8 } from '../encoding/text.ts';
import { isInterrupted, isReasonCode, POIError } from '../errors.ts';
import { canonicalJSON, ordinal } from '../json/canonical.ts';
import { wellFormed } from '../json/parse.ts';
import { isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import { DEFAULT_VERIFICATION_LIMITS } from '../verificationBudget.ts';
import { stepRequirement } from '../verificationTrace.ts';
import {
    type ReportEvidence,
    MAX_EVIDENCE_BYTES,
    MAX_REPORT_BYTES,
    REPORT_VERSION,
    type VerificationReport,
    type VerificationReportPlan,
} from './model.ts';

export function demand(ok: boolean, what: string): asserts ok {
    if (!ok) throw new POIError('Invalid verification report: ' + what, { code: 'REPORT_INVALID' });
}

export function digest(bytes: Uint8Array): string {
    return toHex(hash('sha256', bytes));
}

/** Read each field once. No user-defined JSON hooks, decimals, lossy strings or sparse arrays. */
export function snapshot(value: unknown, depth = 0): JSONValue {
    demand(depth <= 64, 'depth');
    if (value === null || typeof value === 'boolean') return value;
    if (typeof value === 'string') {
        demand(wellFormed(value) === value, 'Unicode');
        return value;
    }
    if (typeof value === 'number') {
        demand(Number.isSafeInteger(value), 'integer');
        return value;
    }
    demand(typeof value === 'object', 'value');
    if (Array.isArray(value)) return Array.from(value, (item: unknown) => snapshot(item, depth + 1));
    demand(Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null, 'object');
    const copy: JSONObject = Object.create(null) as JSONObject;
    for (const [name, field] of Object.entries(value)) {
        demand(wellFormed(name) === name, 'property');
        copy[name] = snapshot(field, depth + 1);
    }
    return copy;
}

export function freeze<T>(value: T): T {
    if (value !== null && typeof value === 'object') {
        for (const child of Object.values(value)) freeze(child);
        Object.freeze(value);
    }
    return value;
}

export function fingerprint(value: unknown): string {
    return digest(utf8(canonicalJSON(snapshot(value))));
}

type Field = (value: JSONValue) => boolean;
type Fields = Record<string, Field>;
const text: Field = value => typeof value === 'string' && value.length > 0;
const flag: Field = value => typeof value === 'boolean';
const count: Field = value => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const time: Field = value => typeof value === 'number' && Number.isSafeInteger(value) && Math.abs(value) <= 8_640_000_000_000_000;
const sha: Field = value => isLowerHex(value, 32);
const one =
    (...values: JSONValue[]): Field =>
    value =>
        values.includes(value);
const list =
    (test: Field): Field =>
    value =>
        Array.isArray(value) && value.every(test);
const texts = list(text);
const nonempty =
    (test: Field): Field =>
    value =>
        Array.isArray(value) && value.length > 0 && value.every(test);
const shape =
    (required: Fields, optional: Fields = {}): Field =>
    value => {
        demand(isObject(value), 'object expected');
        for (const key of Object.keys(required)) demand(Object.hasOwn(value, key), 'missing ' + key);
        for (const [key, field] of Object.entries(value)) {
            const rule = Object.hasOwn(required, key) ? required[key] : Object.hasOwn(optional, key) ? optional[key] : undefined;
            demand(rule?.(field) === true, key);
        }
        return true;
    };

const limits: Fields = Object.fromEntries(Object.keys(DEFAULT_VERIFICATION_LIMITS).map(key => [key, count]));
const usage = shape({
    hashes: count,
    signatureVerifications: count,
    signatureCacheHits: count,
    materialCacheHits: count,
    meterCandidates: count,
    traceSteps: count,
    elapsedMs: count,
});
const revocations = list(shape({ keyId: text, invalidFrom: time }));
const meterSource = one('evse-meter', 'station-meter', 'charging-station');
const profiles = one('qi-bundle', 'historical-meter', 'session-evidence');
const targets = {
    'qi-bundle': shape(
        {},
        { chargingStationOperatorId: text, chargingStationId: text, evseId: text, meterId: text, meterSource },
    ),
    'historical-meter': shape(
        { evseId: text, meterSerialNumber: text, keyFormat: one('spki-der', 'cose-key'), measurementTimes: nonempty(time) },
        {
            meterId: text,
            keyId: text,
            keyAlgorithm: text,
            meterSource,
            signatureMethod: text,
            trustedCertificates: texts,
            requireCertificateChain: flag,
            allowEmptyTrustedCertificates: flag,
            acceptedCertificateAlgorithms: texts,
        },
    ),
    'session-evidence': shape({ evseId: text }),
};
const witness = { witnessesSha256: sha, requiredWitnesses: count };
const policies = {
    'qi-bundle': shape(
        {},
        {
            requireTypeExamination: flag,
            requireQualitySystemApproval: flag,
            requireDeclarationOfConformity: flag,
            requireCalibrationCertificate: flag,
            requireCompleteDeclarationCertificates: flag,
            requirePassingCalibration: flag,
            requireAccreditedCalibration: flag,
            requireNotDueForRecalibration: flag,
            revocations,
        },
    ),
    'historical-meter': shape({ trustedIdentityKeyIds: nonempty(text) }, { ...witness, requirePublication: flag, revocations }),
    'session-evidence': shape({}, witness),
};
export const timeBasis = {
    'qi-bundle': 'evaluation',
    'historical-meter': 'signed-measurement-timestamps',
    'session-evidence': 'charging-start',
} as const;

export function localPlan(plan: VerificationReportPlan): VerificationReportPlan {
    const copy = snapshot(plan);
    demand(isObject(copy) && profiles(copy['profile'] ?? null), 'profile');
    const profile = copy['profile'] as VerificationReportPlan['profile'];
    shape(
        { profile: profiles, evaluatedAt: time, authoritySha256: sha, policy: policies[profile], target: targets[profile] },
        { limits: shape({}, limits) },
    )(copy);
    // Record effective policy even if callers relied on a verifier default.
    const policy = copy['policy'];
    demand(isObject(policy), 'policy');
    const defaults = {
        'qi-bundle': {
            requireTypeExamination: false,
            requireQualitySystemApproval: false,
            requireDeclarationOfConformity: false,
            requireCalibrationCertificate: false,
            requireCompleteDeclarationCertificates: true,
            requirePassingCalibration: true,
            requireAccreditedCalibration: true,
            requireNotDueForRecalibration: true,
            revocations: [],
        },
        'session-evidence': { requiredWitnesses: 0 },
        'historical-meter': { requiredWitnesses: 0, requirePublication: false, revocations: [] },
    };
    copy['policy'] = { ...defaults[profile], ...policy };
    return freeze(copy as unknown as VerificationReportPlan);
}

export function checkRoles(profile: VerificationReportPlan['profile'], roles: readonly string[], witnesses: boolean): void {
    const sequence = roles.join(' ');
    switch (profile) {
        case 'qi-bundle':
            demand(/^(network|trust-anchor station-proof)( document)*( ptb-xml)*$/u.test(sequence), 'bundle inputs');
            break;
        case 'historical-meter':
            demand(
                sequence === 'trust-anchor session' + (witnesses ? ' witnesses' : '') ||
                    sequence === 'trust-anchor key-statement historical-evidence' + (witnesses ? ' witnesses' : ''),
                'meter inputs',
            );
            break;
        case 'session-evidence':
            demand(sequence === 'session-evidence' + (witnesses ? ' witnesses' : ''), 'session inputs');
            break;
    }
}

const provenance = { source: text, receivedAt: time };
export const role = one(
    'network',
    'trust-anchor',
    'station-proof',
    'document',
    'ptb-xml',
    'session',
    'key-statement',
    'historical-evidence',
    'witnesses',
    'session-evidence',
);

function checkInputs(report: VerificationReport): void {
    checkRoles(
        report.profile,
        report.inputs.map(item => item.role),
        'witnessesSha256' in report.policy,
    );
    let total = 0;
    for (const item of report.inputs) {
        total += item.byteLength;
        demand(total <= MAX_EVIDENCE_BYTES, 'aggregate input size');
        if (report.evidence === 'full') {
            demand(typeof item.base64 === 'string' && item.base64.length === Math.ceil(item.byteLength / 3) * 4, 'embedded size');
            const bytes = fromBase64(item.base64);
            demand(bytes.length === item.byteLength && digest(bytes) === item.sha256, 'embedded digest');
        } else demand(item.base64 === undefined, 'unexpected embedded bytes');
    }
}

export function inputsDigest(inputs: readonly ReportEvidence[]): string {
    return fingerprint(inputs.map(({ base64: _base64, ...description }) => description));
}

/**
 * What a replay compares with the original: everything but the creation time and the elapsed runtime, or, by `findings`,
 * only the inputs, the configuration and the decision, without the software, time zone database, trace, algorithms and
 * counters of whoever created it.
 */
export function replayFingerprint(report: VerificationReport, match: 'exact' | 'findings'): string {
    if (match === 'exact') {
        const { createdAt: _createdAt, ...rest } = report;
        return fingerprint({ ...rest, usage: { ...report.usage, elapsedMs: 0 } });
    }
    const { profile, evaluatedAt, timeBasis, authoritySha256, policy, targetSha256, limits, inputsSha256, decision } = report;
    return fingerprint({
        profile,
        evaluatedAt,
        timeBasis,
        authoritySha256,
        policy,
        targetSha256,
        limits,
        inputsSha256,
        decision,
    });
}

export function configurationDigest(
    report: Pick<
        VerificationReport,
        'profile' | 'evaluatedAt' | 'timeBasis' | 'timeZoneDatabase' | 'authoritySha256' | 'policy' | 'targetSha256' | 'limits'
    >,
): string {
    const { profile, evaluatedAt, timeBasis, timeZoneDatabase, authoritySha256, policy, targetSha256, limits } = report;
    return fingerprint({ profile, evaluatedAt, timeBasis, timeZoneDatabase, authoritySha256, policy, targetSha256, limits });
}

const findings = {
    'qi-bundle': shape(
        {
            profile: one('qi-bundle'),
            complianceLevel: one('partial', 'calibrated', 'conformity-assessed', 'full-metrological-chain'),
        },
        { validUntil: time },
    ),
    'historical-meter': shape({
        profile: one('historical-meter'),
        keyIds: nonempty(text),
        keyAlgorithms: nonempty(text),
        independentTime: one('not-proven'),
        latestVersion: one('not-proven'),
        publicationRequired: flag,
    }),
    'session-evidence': shape({ profile: one('session-evidence'), commitId: text, chargingStarted: time, checkpoints: count }),
};

function checkSteps(steps: JSONValue[]): number {
    let n = 0;
    for (const step of steps) {
        demand(isObject(step), 'step');
        shape(
            {
                id: text,
                requirement: text,
                result: one('valid', 'invalid', 'missing', 'ignored', 'not-applicable', 'not-proven', 'incomplete'),
            },
            {
                evaluatedAt: time,
                signedAt: time,
                reasonCode: code => code === 'UNEXPECTED_ERROR' || isReasonCode(code),
                inputDigest: text,
                commitId: text,
                checkpointId: text,
                keyId: text,
                holderId: text,
                witnessId: text,
                required: count,
                counted: count,
                disposition: one(
                    'counted',
                    'duplicate',
                    'unknown',
                    'unauthorized',
                    'revoked',
                    'time',
                    'profile',
                    'subject',
                    'role',
                    'signature',
                    'price',
                    'status',
                ),
                children: Array.isArray,
            },
        )(step);
        demand(stepRequirement(step['id'] as string) === step['requirement'], 'step mapping');
        n += 1 + (Array.isArray(step['children']) ? checkSteps(step['children']) : 0);
    }
    return n;
}

/** All imports pass through a closed schema before they may reach replay. */
export function validateReport(input: unknown): VerificationReport {
    const value = snapshot(input);
    demand(isObject(value) && profiles(value['profile'] ?? null), 'profile');
    const profile = value['profile'] as VerificationReportPlan['profile'];
    shape(
        {
            version: one(REPORT_VERSION),
            profile: profiles,
            software: shape({ name: text, version: text }),
            createdAt: time,
            evaluatedAt: time,
            timeBasis: one(timeBasis[profile]),
            timeZoneDatabase: text,
            authoritySha256: sha,
            policy: policies[profile],
            targetSha256: sha,
            limits: shape(limits),
            configurationSha256: sha,
            evidence: one('digests', 'full'),
            inputsSha256: sha,
            inputs: nonempty(
                shape({ role, sha256: sha, byteLength: count }, { ...provenance, base64: field => typeof field === 'string' }),
            ),
            algorithms: texts,
            decision: isObject,
            steps: Array.isArray,
            usage,
        },
        { target: targets[profile] },
    )(value);
    const report = value as unknown as VerificationReport;
    demand(report.inputs.length <= 1024, 'input count');
    checkInputs(report);
    demand(inputsDigest(report.inputs) === report.inputsSha256, 'input manifest');
    demand((report.target !== undefined) === (report.evidence === 'full'), 'target disclosure');
    if (report.target !== undefined) demand(fingerprint(report.target) === report.targetSha256, 'target digest');
    demand(configurationDigest(report) === report.configurationSha256, 'configuration digest');
    demand(
        report.algorithms.every((name, i, all) => i === 0 || ordinal(all[i - 1] ?? '', name) < 0),
        'algorithm order',
    );
    const decision = value['decision'];
    demand(isObject(decision), 'decision');
    if (decision['result'] === 'valid') {
        shape({ result: one('valid'), finding: findings[profile] })(decision);
        const root = report.steps.at(-1);
        const expected = {
            'qi-bundle': 'qi.bundle',
            'historical-meter': 'meter.history',
            'session-evidence': 'session.evidence',
        };
        demand(root?.id === expected[profile] && root.result === 'valid', 'successful root');
    } else {
        const code = decision['reasonCode'];
        demand(isReasonCode(code), 'refusal');
        const result = isInterrupted(new POIError('', { code })) ? 'incomplete' : 'invalid';
        shape({ result: one(result), reasonCode: isReasonCode })(decision);
    }
    demand(checkSteps(value['steps'] as JSONValue[]) === report.usage.traceSteps, 'trace count');
    demand(
        report.usage.traceSteps <= report.limits.maxTraceSteps &&
            report.usage.hashes <= report.limits.maxHashes &&
            report.usage.signatureVerifications <= report.limits.maxSignatureVerifications &&
            report.usage.meterCandidates <= report.limits.maxMeterCandidates,
        'resource count',
    );
    demand(utf8(canonicalJSON(value)).length <= MAX_REPORT_BYTES, 'report size');
    return freeze(report);
}
