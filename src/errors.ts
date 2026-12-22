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

// Stable public identifiers. Human-readable messages remain compatible with WWCP_POI3.
export const measurementKeyReasons = {
    'missing-meter': 'METER_MISSING',
    'identity-mismatch': 'METER_IDENTITY_MISMATCH',
    'ambiguous-key': 'METER_KEY_AMBIGUOUS',
    'unsupported-key': 'METER_KEY_UNSUPPORTED',
    'invalid-key': 'METER_KEY_INVALID',
    'unsupported-signature-method': 'METER_SIGNATURE_METHOD_UNSUPPORTED',
    'untrusted-certificate': 'METER_CERTIFICATE_UNTRUSTED',
} as const;

const refusalCodes = [
    'RESOURCE_LIMIT_EXCEEDED',
    'DOCUMENT_TOO_LARGE',
    'NESTING_LIMIT_EXCEEDED',
    'SIGNATURE_LIMIT_EXCEEDED',
    'VERIFICATION_BUDGET_EXCEEDED',
    'VERIFICATION_TIMEOUT',
    'VERIFICATION_ABORTED',
    'REPORT_INVALID',
    'REPORT_MISMATCH',
    'REPORT_SIGNER_UNTRUSTED',
    'INVALID_DATA',
    'INVALID_JSON',
    'INVALID_POLICY',
    'INVALID_TIME',
    'UNSUPPORTED_ALGORITHM',
    'SIGNATURE_INVALID',
    'SIGNATURE_KEY_MISMATCH',
    'TRUST_REQUIRED',
    'TRUST_MISMATCH',
    'TRUST_QUORUM_NOT_REACHED',
    'KEY_STATEMENT_EXPIRED',
    'KEY_STATEMENT_NOT_YET_VALID',
    'IDENTITY_KEY_INVALID',
    'AUTHORIZATION_DEADLINE',
    'AUTHORITY_LINEAGE_INVALID',
    'STATION_PROOF_INVALID',
    'STATION_SELECTION_INVALID',
    'ATTESTATION_QUORUM_NOT_REACHED',
    'KEY_REVOKED',
    'METER_KEY_REVOKED',
    'METER_COVERAGE_MISSING',
    'METER_ASSIGNMENT_CONFLICT',
    'CHECKPOINT_MISSING',
    'CHECKPOINT_INVALID',
    'CHECKPOINT_INCOMPLETE',
    'CHECKPOINT_CONFLICT',
    'CHECKPOINT_LINE_INVALID',
    'CHECKPOINT_QUORUM_NOT_REACHED',
    'WITNESS_QUORUM_NOT_REACHED',
    'EVIDENCE_CHAIN_INVALID',
    'EVIDENCE_OBSERVATION_INVALID',
    'EVIDENCE_RENEWAL_OVERDUE',
    'EVIDENCE_ALGORITHM_INVALID',
    'EVIDENCE_KEY_TOO_SMALL',
    'PRICE_MISSING',
    'PRICE_INVALID',
    'PRICE_AMBIGUOUS',
    'PRICE_AGREEMENT_INVALID',
    'PRICE_PROFILE_UNSUPPORTED',
    'PRICE_PUBLICATION_INVALID',
    'CONSENT_INVALID',
    'ARCHIVE_INVALID',
    'ARCHIVE_COVERAGE_MISSING',
    'ARCHIVE_ROOT_MISMATCH',
    'QI_DOCUMENT_INVALID',
    'QI_DOCUMENT_MISSING',
    'QI_TARGET_MISMATCH',
    'CALIBRATION_FAILED',
    'CALIBRATION_EXPIRED',
] as const;
export type POIErrorCode = (typeof refusalCodes)[number] | (typeof measurementKeyReasons)[keyof typeof measurementKeyReasons];

const reasons = new Set<string>([...refusalCodes, ...Object.values(measurementKeyReasons)]);
export function isReasonCode(value: unknown): value is POIErrorCode {
    return typeof value === 'string' && reasons.has(value);
}

/**
 * What every refusal of this library throws: the data are not what POI says they must be, or do not verify.
 * Its message says why, as the C# implementation would.
 */
export class POIError extends Error {
    /** MeasurementKeyError keeps its original lower-case code for existing consumers. */
    public readonly code: POIErrorCode | keyof typeof measurementKeyReasons;
    public readonly reasonCode: POIErrorCode;

    constructor(message: string, options?: { code?: POIErrorCode; cause?: unknown }) {
        super(message, options);
        this.name = 'POIError';
        this.reasonCode = options?.code ?? (options?.cause instanceof POIError ? options.cause.reasonCode : 'INVALID_DATA');
        this.code = this.reasonCode;
    }
}

const interruptions = new Set<POIErrorCode>([
    'RESOURCE_LIMIT_EXCEEDED',
    'DOCUMENT_TOO_LARGE',
    'NESTING_LIMIT_EXCEEDED',
    'SIGNATURE_LIMIT_EXCEEDED',
    'VERIFICATION_BUDGET_EXCEEDED',
    'VERIFICATION_TIMEOUT',
    'VERIFICATION_ABORTED',
]);

export function isInterrupted(error: unknown): boolean {
    return error instanceof POIError && interruptions.has(error.reasonCode);
}

/** The value, or a refusal with the given reason where it is missing. */
export function required<T>(value: T | null | undefined, reason: string): T {
    if (value === null || value === undefined) throw new POIError(reason);

    return value;
}

/** The result of a check that does not throw: verified, or refused with the reason. */
export type Checked<T = true> =
    | { readonly ok: true; readonly value: T }
    | { readonly ok: false; readonly error: string; readonly reasonCode: POIErrorCode; readonly incomplete?: true };

/** Runs a check that throws a POIError, and returns its result or the reason it refused. */
export function check<T>(fn: () => T): Checked<T> {
    try {
        return { ok: true, value: fn() };
    } catch (e) {
        if (e instanceof POIError)
            return { ok: false, error: e.message, reasonCode: e.reasonCode, ...(isInterrupted(e) ? { incomplete: true } : {}) };
        throw e;
    }
}
