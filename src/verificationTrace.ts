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

import { currentBudget } from './verificationBudget.ts';
import { isInterrupted, POIError, type POIErrorCode } from './errors.ts';

// Stable IDs link observations to the relevant WWCP/POI sections. Local policy has no wire representation.
const requirements = {
    'trust.evaluate': '13',
    'trust.identity': '13',
    'trust.signature': '13',
    'trust.quorum': '13',
    'session.evidence': 'A10',
    'document.keys': '14',
    'checkpoint.record': '14.13',
    'station.verify': '8.4',
    'station.proof': '8.4',
    'station.attestation': '8.5',
    'station.quorum': '8.5',
    'meter.binding': '14.1',
    'meter.history': '14.2',
    'meter.candidate': '14.2',
    'meter.revocation': '14.2',
    'meter.selection': '14.2',
    'meter.publication': '14.2',
    'meter.independent-time': '14.2',
    'meter.latest-version': '14.2',
    'checkpoint.verify': '10.2',
    'checkpoint.signature': '10.2',
    'checkpoint.quorum': '10.2',
    'checkpoint.witnesses': '10.2',
    'checkpoint.inclusion': '10.4',
    'price.verify': '14.4',
    'price.assess': '14.4',
    'price.signatures': '14.4',
    'price.agreement': '14.4',
    'price.applicability': '14.4',
    'price.publication': '14.4',
    'price.before-start': '14.6',
    'price.consent': '14.9',
    'archive.integrity': '10.6',
    'archive.verify': '10.6',
    'archive.batch': '10.6',
    'archive.commits': '10.6',
    'qi.bundle': '14.10',
    'qi.document': '14.10',
    'qi.target': '14.10',
    'qi.ptb.parse': 'A17',
    'qi.ptb.laboratory': 'A17',
    'qi.ptb.signature': 'A17',
    'qi.ptb.accreditation': 'A17',
    'qi.ptb.item': 'A17',
    'qi.ptb.revocation': 'A17',
    'qi.ptb.conformity': 'A17',
    'qi.ptb.recalibration': 'A17',
} as const;

export function stepRequirement(id: string): string | undefined {
    return Object.hasOwn(requirements, id) ? requirements[id as VerificationStepId] : undefined;
}

export type VerificationStepId = keyof typeof requirements;
export type VerificationResult = 'valid' | 'invalid' | 'missing' | 'ignored' | 'not-applicable' | 'not-proven' | 'incomplete';

/** Only scalar metadata. Never retain signed documents, raw keys, signatures or free-form exception messages. */
interface StepDetails {
    readonly reasonCode?: POIErrorCode | 'UNEXPECTED_ERROR';
    readonly evaluatedAt?: number;
    readonly signedAt?: number;
    readonly inputDigest?: string;
    readonly commitId?: string;
    readonly checkpointId?: string;
    readonly keyId?: string;
    readonly holderId?: string;
    readonly witnessId?: string;
    readonly required?: number;
    readonly counted?: number;
    readonly disposition?:
        | 'counted'
        | 'duplicate'
        | 'unknown'
        | 'unauthorized'
        | 'revoked'
        | 'time'
        | 'profile'
        | 'subject'
        | 'role'
        | 'signature'
        | 'price'
        | 'status';
}

export interface VerificationStep extends StepDetails {
    readonly id: VerificationStepId;
    readonly requirement: string;
    readonly result: VerificationResult;
    readonly children?: readonly VerificationStep[];
}

/** One caller-owned, synchronous diagnostic collector per operation. Never use as authorization input. */
export class VerificationTrace {
    private entries: VerificationStep[] = [];

    public get steps(): readonly VerificationStep[] {
        return Object.freeze([...this.entries]);
    }

    public toJSON(): { readonly version: 1; readonly steps: readonly VerificationStep[] } {
        return Object.freeze({ version: 1, steps: this.steps });
    }

    public record(id: VerificationStepId, result: VerificationResult, details: StepDetails = {}): void {
        currentBudget()?.consume('traceSteps');
        this.entries.push(Object.freeze({ id, requirement: requirements[id], result, ...details }));
    }

    /** Retain nested decisions even when the verifier throws. A failed candidate need not fail its parent. */
    public capture<T>(
        id: VerificationStepId,
        action: () => T,
        describe?: (value: T) => StepDetails & { result?: VerificationResult },
        context?: StepDetails,
    ): T {
        currentBudget()?.consume('traceSteps');
        const parent = this.entries;
        const children: VerificationStep[] = [];
        this.entries = children;
        let outcome: StepDetails & { result?: VerificationResult } = {};
        try {
            const value = runStep(action);
            outcome = describe?.(value) ?? {};
            return value;
        } catch (error) {
            outcome = {
                result: isInterrupted(error) ? 'incomplete' : 'invalid',
                reasonCode: error instanceof POIError ? error.reasonCode : 'UNEXPECTED_ERROR',
            };
            throw error;
        } finally {
            this.entries = parent;
            parent.push(
                Object.freeze({
                    id,
                    requirement: requirements[id],
                    result: 'valid',
                    ...context,
                    ...outcome,
                    ...(children.length === 0 ? {} : { children: Object.freeze(children) }),
                }),
            );
        }
    }
}

function runStep<T>(action: () => T): T {
    const budget = currentBudget();
    if (budget === undefined) return action();
    budget.poll();
    try {
        return action();
    } finally {
        budget.poll();
    }
}

/** Skip both collection and metadata calculation unless a trace was explicitly requested. */
export function traced<T>(
    trace: VerificationTrace | undefined,
    id: VerificationStepId,
    action: () => T,
    describe?: (value: T) => StepDetails & { result?: VerificationResult },
    context?: StepDetails,
): T {
    return trace === undefined ? runStep(action) : trace.capture(id, action, describe, context);
}
