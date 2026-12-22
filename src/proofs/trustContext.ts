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

import { currentBudget } from '../verificationBudget.ts';
import { traced, type VerificationTrace } from '../verificationTrace.ts';
import { FIRST_EPOCH, type Epoch } from '../history/epoch.ts';
import { timeOf } from '../common.ts';
import { canonicalJSONBytes } from '../json/canonical.ts';
import { toHex } from '../encoding/text.ts';
import { hash } from '../crypto/hash.ts';
import type { POIPublicKey } from '../keys.ts';
import type { KeyStatement } from './keyStatement.ts';
import { TrustAnchor } from './trustAnchor.ts';
import { POIError, type POIErrorCode } from '../errors.ts';

export interface TrustEvaluationOptions {
    readonly trustedIdentityKeyIds: Iterable<string>;
    readonly otherIdentityKeys?: readonly POIPublicKey[];
    readonly at?: number | Date | string;
}

/** Diagnostics keep mathematical validity, local authorization and distinct-holder consensus separate. */
export interface TrustEvaluation {
    readonly signatures: 'valid' | 'invalid';
    readonly signers: 'valid' | 'invalid';
    readonly quorum: 'valid' | 'invalid';
    readonly validity: 'valid' | 'invalid';
    readonly trustedHolderCount: number;
    readonly requiredConsensus: number;
    readonly signatureCount: number;
    /** Import and optional manual authorization are allowed even without a trusted quorum. */
    readonly canTrustKeys: boolean;
    readonly verificationError?: string;
    readonly reasonCode?: POIErrorCode;
    readonly context?: TrustContext;
}

/**
 * A locally authorized bootstrap policy and a verified statement, evaluated at one time. The application supplies
 * trusted key IDs, from its bundled roots and explicit user decisions after applying local exclusions. The library
 * intersects them with the original holder groups and verifies every signature whose key is given, holder consistency,
 * time and quorum; a signature by a key neither the statement names nor the application gave is passed over and counts
 * for no holder.
 * Importing an anchor is not authorization. This object is not a revocation service: recreate it from current local
 * decisions for each operation. It is not persisted, and cannot be constructed from a serialized green flag.
 */
export class TrustContext {
    public readonly anchor: TrustAnchor;
    public readonly authorizedAnchor: TrustAnchor;
    public readonly trustedHolders: readonly (readonly string[])[];
    public readonly roamingNetworkId: string;
    public readonly roamingNetworkOperatorId: string;
    public readonly keyStatementDigest: string;
    public readonly requiredConsensus: number;
    public readonly validUntil: number;

    private constructor(
        anchor: TrustAnchor,
        holders: readonly (readonly string[])[],
        private readonly statement: KeyStatement,
        public readonly evaluatedAt: number,
        public readonly epoch: Epoch = FIRST_EPOCH,
        public readonly epochs: readonly Epoch[] = [FIRST_EPOCH],
    ) {
        this.anchor = frozenAnchor(anchor);
        this.trustedHolders = Object.freeze(holders.map(holder => Object.freeze([...holder])));
        // The wire format permits no empty groups. Removing empty groups never splits a holder or reduces the quorum.
        this.authorizedAnchor = frozenAnchor(
            TrustAnchor.create(
                anchor.id,
                anchor.urls,
                holders.filter(holder => holder.length > 0),
                anchor.minConsensus,
                anchor.name,
                anchor.description,
            ),
        );
        this.roamingNetworkId = statement.roamingNetworkId;
        this.roamingNetworkOperatorId = statement.roamingNetworkOperatorId;
        this.keyStatementDigest = statementDigest(statement);
        this.requiredConsensus = Math.max(anchor.minConsensus, statement.minConsensus);
        this.validUntil = statement.validUntil;
        Object.freeze(this);
    }

    /** Attach only profiles established by a verified transition; the bootstrap keeps the first epoch. */
    public static withEpoch(reference: TrustContext, epoch: Epoch, epochs: readonly Epoch[] = [epoch]): TrustContext {
        return new TrustContext(
            reference.anchor,
            reference.trustedHolders,
            reference.statement,
            reference.evaluatedAt,
            epoch,
            Object.freeze([...epochs]),
        );
    }
    public static create(
        anchor: TrustAnchor,
        statement: KeyStatement,
        options: TrustEvaluationOptions,
        trace?: VerificationTrace,
    ): TrustContext {
        const result = TrustContext.evaluate(anchor, statement, options, trace);
        if (result.context === undefined)
            throw new POIError(result.verificationError ?? 'No locally authorized trust quorum', { code: result.reasonCode });
        return result.context;
    }

    public static evaluate(
        anchor: TrustAnchor,
        statement: KeyStatement,
        options: TrustEvaluationOptions,
        trace?: VerificationTrace,
    ): TrustEvaluation {
        return traced<TrustEvaluation>(
            trace,
            'trust.evaluate',
            () => TrustContext.checkTrust(anchor, statement, options, trace),
            result => ({
                result: result.context === undefined ? 'invalid' : 'valid',
                reasonCode: result.reasonCode,
                inputDigest: result.context?.keyStatementDigest,
                evaluatedAt: result.context?.evaluatedAt,
            }),
        );
    }

    private static checkTrust(
        anchor: TrustAnchor,
        statement: KeyStatement,
        options: TrustEvaluationOptions,
        trace?: VerificationTrace,
    ): TrustEvaluation {
        const at = timeOf(options.at);
        if (!Number.isFinite(at)) throw new POIError('Invalid trust evaluation time', { code: 'INVALID_TIME' });
        if (statement.roamingNetworkId !== anchor.id)
            throw new POIError('The key statement belongs to another roaming network', { code: 'TRUST_MISMATCH' });
        const trusted = new Set(options.trustedIdentityKeyIds);
        const holders = anchor.holders.map(holder => holder.filter(id => trusted.has(id)));
        if (trace !== undefined)
            for (const id of anchor.keys)
                trace.record('trust.identity', trusted.has(id) ? 'valid' : 'ignored', { keyId: id, evaluatedAt: at });
        const pool = [...statement.identityKeys, ...(options.otherIdentityKeys ?? [])];
        const signedBy = new Set<string>();
        let signaturesValid = true;
        let keysValid = true;
        let verificationError: string | undefined;
        let reasonCode: POIErrorCode | undefined;
        try {
            currentBudget()?.ensure('maxSignatures', statement.signatures.length);
            for (const signature of statement.signatures) {
                // By a key that is not given, e.g. one of the statement before that left with this one: passed over,
                // as it can not be verified here, and counted for nothing.
                const key = pool.find(key => key.id === signature.keyId);
                if (key === undefined) {
                    trace?.record('trust.signature', 'ignored', { keyId: signature.keyId, disposition: 'unknown' });
                    continue;
                }
                try {
                    statement.verifySignature(signature, key);
                } catch (error) {
                    currentBudget()?.poll();
                    trace?.record('trust.signature', 'invalid', { keyId: key.id, reasonCode: 'SIGNATURE_INVALID' });
                    throw error;
                }
                const validAtSigning = key.isValidAt(statement.signedAt);
                if (trace !== undefined) {
                    // A key not valid when it signed counts for nothing: the statement fails for it (keysValid).
                    const group = holders.find(holder => holder.includes(key.id));
                    trace.record('trust.signature', 'valid', {
                        keyId: key.id,
                        holderId: key.holder,
                        signedAt: statement.signedAt,
                        disposition: !validAtSigning
                            ? 'time'
                            : group === undefined
                              ? 'unauthorized'
                              : group.some(id => signedBy.has(id))
                                ? 'duplicate'
                                : 'counted',
                    });
                }
                if (!validAtSigning) keysValid = false;
                signedBy.add(signature.keyId);
            }
        } catch (error) {
            currentBudget()?.poll();
            signaturesValid = false;
            reasonCode = 'SIGNATURE_INVALID';
            verificationError = error instanceof Error ? error.message : String(error);
        }
        const trustedHolderCount = holders.filter(holder => holder.some(id => signedBy.has(id))).length;
        let quorumValid = false;
        try {
            statement.verifyHolders(holders, options.otherIdentityKeys, { minConsensus: anchor.minConsensus, at });
            quorumValid = true;
        } catch (error) {
            currentBudget()?.poll();
            reasonCode ??= error instanceof POIError ? error.reasonCode : 'TRUST_QUORUM_NOT_REACHED';
            verificationError ??= error instanceof Error ? error.message : String(error);
        }
        const validityValid = keysValid && statement.isValidAt(at);
        if (!validityValid) reasonCode ??= 'IDENTITY_KEY_INVALID';
        const requiredConsensus = Math.max(anchor.minConsensus, statement.minConsensus);
        trace?.record('trust.quorum', quorumValid ? 'valid' : 'invalid', {
            evaluatedAt: at,
            counted: trustedHolderCount,
            required: requiredConsensus,
            reasonCode,
        });
        return Object.freeze({
            signatures: signaturesValid ? 'valid' : 'invalid',
            signers: trustedHolderCount > 0 ? 'valid' : 'invalid',
            quorum: quorumValid ? 'valid' : 'invalid',
            validity: validityValid ? 'valid' : 'invalid',
            trustedHolderCount,
            requiredConsensus,
            ...(reasonCode === undefined ? {} : { reasonCode }),
            signatureCount: statement.signatures.length,
            canTrustKeys: signaturesValid && validityValid,
            ...(verificationError === undefined ? {} : { verificationError }),
            ...(signaturesValid && quorumValid && validityValid
                ? { context: new TrustContext(anchor, holders, statement, at) }
                : {}),
        });
    }

    /** The context represents exactly one evaluation time; a different time requires fresh local decisions. */
    public evaluationTime(at?: number | Date | string): number {
        if (at !== undefined && timeOf(at) !== this.evaluatedAt)
            throw new POIError('Recreate the trust context for a different evaluation time', { code: 'INVALID_TIME' });
        return this.evaluatedAt;
    }

    /** Rechecks supplied signatures and binds their signed content to the verified statement. */
    public verifyStatement(
        statement: KeyStatement,
        otherIdentityKeys: readonly POIPublicKey[] = [],
        at?: number | Date | string,
    ): ReturnType<KeyStatement['verifyHolders']> {
        const time = this.evaluationTime(at);
        if (
            statement.roamingNetworkId !== this.roamingNetworkId ||
            statement.roamingNetworkOperatorId !== this.roamingNetworkOperatorId ||
            statementDigest(statement) !== this.keyStatementDigest
        )
            throw new POIError('The operator or key statement differs from the authorized trust context', {
                code: 'TRUST_MISMATCH',
            });
        return statement.verifyHolders(this.trustedHolders, otherIdentityKeys, {
            minConsensus: this.anchor.minConsensus,
            at: time,
        });
    }
}

/** The trust anchor a verifier checks against: of a context the one naming only the identity keys authorized locally. */
export function anchorOf(basis: TrustAnchor | TrustContext): TrustAnchor {
    return basis instanceof TrustContext ? basis.authorizedAnchor : basis;
}

/** Embedded contexts and signature ordering do not change the identity of the signed statement content. */
function statementDigest(statement: KeyStatement): string {
    return toHex(hash('sha256', canonicalJSONBytes(statement.content())));
}

function frozenAnchor(anchor: TrustAnchor): TrustAnchor {
    const copy = TrustAnchor.parse(anchor.toQRCode());
    for (const holder of copy.holders) Object.freeze(holder);
    Object.freeze(copy.holders);
    Object.freeze(copy.urls);
    Object.freeze(copy.name);
    Object.freeze(copy.description);
    return Object.freeze(copy);
}
