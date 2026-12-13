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
import { currentBudget, limitedList } from '../verificationBudget.ts';
import { traced, type VerificationTrace } from '../verificationTrace.ts';
import { requireObject, requireArray, requireString, requireTimestamp, onlyProperties } from '../common.ts';
import { asText, isObject, type JSONValue, type JSONObject } from '../json/value.ts';
import { canonicalJSONBytes } from '../json/canonical.ts';
import { isLowerHex, toHex } from '../encoding/text.ts';
import { verifySignature } from '../crypto/signature.ts';
import { TrustContext } from '../proofs/trustContext.ts';
import { ChargingStationProof } from '../proofs/stationProof.ts';
import { PriceStatement, PriceStatementProof } from '../proofs/priceStatement.ts';
import { Checkpoint } from '../history/checkpoint.ts';
import { verifyCheckpointLine } from './checkpoints.ts';
import {
    verifyChargingStation,
    verifyPriceStatements,
    type VerifiedChargingStation,
    type VerifiedPrice,
} from './chargingStation.ts';
import {
    HistoricalTrustContext,
    checkpointPolicyResult,
    historicalOperatorContext,
    verifyAuthorizedCheckpoint,
    type CheckpointPolicyResult,
    type HistoricalMeterPolicy,
} from './historicalMeasurements.ts';
import { POIPublicKey } from '../keys.ts';
import {
    verifyPricePublication,
    type WitnessPublicationPolicy,
    type PricePublicationVerification,
} from './pricePublication.ts';
import {
    verifyCustomerConsentReceipt,
    type CustomerConsentPolicy,
    type CustomerConsentStatus,
    type CustomerConsentVerification,
} from './customerConsent.ts';
import { POIError, type POIErrorCode } from '../errors.ts';
import { grossRates } from './grossRates.ts';

export const SESSION_PRICE_EVIDENCE_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/sessionPriceEvidence/v1';
export const SESSION_PRICE_AGREEMENT_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/sessionPriceAgreement/v1';
export const SIMPLE_GROSS_PRICE_PROFILE = 'chargy-gross-rates/v1';
/** The same gross rates of a session started through an e-mobility provider, of a contract with it (`contract`): the
 *  rates the CPO charges the provider, not those the provider charges its customer. */
export const CONTRACT_GROSS_PRICE_PROFILE = 'chargy-contract-gross-rates/v1';
/** The profile of gross rates of each charging mode: the simple one of a session paid ad hoc, that of contracts of one
 *  through an e-mobility provider. */
const GROSS_PRICE_PROFILES: ReadonlyMap<string, string> = new Map([
    ['adhoc', SIMPLE_GROSS_PRICE_PROFILE],
    ['contract', CONTRACT_GROSS_PRICE_PROFILE],
]);
/** Experimental CPO assertion, distinct from customer consent. */
export class SessionPriceAgreement {
    private constructor(
        public readonly json: JSONObject,
        public readonly chargingStarted: number,
        public readonly signedAt: number,
    ) {}
    public static parse(value: JSONValue): SessionPriceAgreement {
        const json = requireObject(value, 'A session price assignment');
        onlyProperties(
            json,
            [
                '@context',
                'roamingNetworkId',
                'EVSEId',
                'meterSerialNumber',
                'chargingStarted',
                'startDocumentSHA256',
                'chargingMode',
                'chargingTariffId',
                'priceStatementDigest',
                'priceBinding',
                'pricingProfile',
                'role',
                'signer',
                'signedAt',
                'algorithm',
                'keyId',
                'value',
            ],
            'A session price assignment',
        );
        if (json['@context'] !== SESSION_PRICE_AGREEMENT_CONTEXT || json['role'] !== 'chargingStationOperator')
            throw new POIError('Unsupported price assignment context/role', { code: 'PRICE_AGREEMENT_INVALID' });
        for (const field of [
            'roamingNetworkId',
            'EVSEId',
            'meterSerialNumber',
            'chargingMode',
            'chargingTariffId',
            'priceBinding',
            'pricingProfile',
            'signer',
            'algorithm',
            'keyId',
            'value',
        ])
            requireString(json, field);
        for (const field of ['startDocumentSHA256', 'priceStatementDigest'])
            if (!isLowerHex(requireString(json, field), 32))
                throw new POIError('Invalid price assignment digest', { code: 'PRICE_AGREEMENT_INVALID' });
        return new SessionPriceAgreement(
            json,
            requireTimestamp(json, 'chargingStarted'),
            requireTimestamp(json, 'signedAt'),
        );
    }
    public signingBytes(): Uint8Array {
        const { value: _, ...signed } = this.json;
        return canonicalJSONBytes(signed);
    }
    public verify(station: VerifiedChargingStation): void {
        if (
            this.json['roamingNetworkId'] !== station.roamingNetwork.id ||
            this.json['signer'] !== station.operator['@id']
        )
            throw new POIError('Foreign price assignment authority', { code: 'PRICE_AGREEMENT_INVALID' });
        const key = station.operatorSigningKeys.find((item) => item.id === this.json['keyId']);
        if (
            key === undefined ||
            !key.isValidAt(this.signedAt) ||
            !key.isValidAt(this.chargingStarted) ||
            !key.maySign('priceStatements')
        )
            throw new POIError('Unauthorized/expired price assignment key', { code: 'PRICE_AGREEMENT_INVALID' });
        verifySignature(
            requireString(this.json, 'algorithm'),
            key.key,
            this.signingBytes(),
            requireString(this.json, 'value'),
        );
    }
}
export interface SessionPriceEvidence {
    readonly evseId: string;
    readonly proof: JSONValue;
    readonly priceStatements: readonly JSONValue[];
    readonly publicationReceipts: readonly JSONValue[];
    readonly witnessCandidates: readonly JSONValue[];
    readonly agreement?: JSONValue;
    readonly consentReceipt?: JSONValue;
    readonly priceProofs: readonly JSONValue[];
    readonly checkpoints: readonly { readonly checkpoint: JSONValue; readonly operator: JSONValue }[];
}
export function parseSessionPriceEvidence(value: JSONValue): SessionPriceEvidence {
    const json = requireObject(value, 'Session price evidence');
    onlyProperties(
        json,
        [
            '@context',
            'EVSEId',
            'chargingStationProof',
            'priceStatements',
            'agreement',
            'priceStatementProofs',
            'checkpoints',
            'publicationReceipts',
            'witnessCandidates',
            'consentReceipt',
        ],
        'Session price evidence',
    );
    if (json['@context'] !== SESSION_PRICE_EVIDENCE_CONTEXT) throw new POIError('Unsupported session price evidence');
    const publicationReceipts =
        json['publicationReceipts'] === undefined
            ? []
            : requireArray(json['publicationReceipts'], 'Publication receipts');
    const witnessCandidates =
        json['witnessCandidates'] === undefined
            ? []
            : requireArray(json['witnessCandidates'], 'Untrusted witness recommendations');
    if (publicationReceipts.length > 64 || witnessCandidates.length > 32)
        throw new POIError('Too many publication receipts or recommendations');
    return {
        publicationReceipts,
        witnessCandidates,
        evseId: requireString(json, 'EVSEId'),
        proof: requireObject(json['chargingStationProof'], 'The priced station proof'),
        priceStatements: limitedList('maxPriceStatements', requireArray(json['priceStatements'], 'Price statements')),
        ...(json['agreement'] === undefined ? {} : { agreement: json['agreement'] }),
        ...(json['consentReceipt'] === undefined ? {} : { consentReceipt: json['consentReceipt'] }),
        priceProofs:
            json['priceStatementProofs'] === undefined
                ? []
                : limitedList('maxPriceStatements', requireArray(json['priceStatementProofs'], 'Price inclusion proofs')),
        checkpoints: (json['checkpoints'] === undefined
            ? []
            : limitedList('maxCheckpoints', requireArray(json['checkpoints'], 'Price checkpoints'))
        ).map((item) => {
            const entry = requireObject(item, 'A price checkpoint entry');
            onlyProperties(entry, ['checkpoint', 'operator'], 'A price checkpoint entry');
            return {
                checkpoint: requireObject(entry['checkpoint'], 'A price checkpoint'),
                operator: requireObject(entry['operator'], 'The checkpoint authority'),
            };
        }),
    };
}
export interface SessionPriceRequest {
    readonly evseId: string;
    readonly meterSerialNumber: string;
    readonly chargingStarted: number;
    readonly startDocumentSHA256: string;
}
export interface SessionPriceVerification {
    readonly checkpointPolicy: CheckpointPolicyResult;
    readonly reasonCodes: readonly POIErrorCode[];
    readonly station: VerifiedChargingStation;
    readonly signatures: 'valid' | 'invalid' | 'missing';
    readonly applicability: 'bound' | 'unbound' | 'missing' | 'invalid' | 'ambiguous' | 'unsupported';
    readonly agreement: 'valid' | 'invalid' | 'missing';
    readonly publication: 'valid' | 'invalid' | 'missing' | 'incomplete';
    readonly publicationBeforeStart: 'not-proven' | 'witnessed-before-signed-start' | 'invalid';
    readonly publicationWitnesses?: PricePublicationVerification;
    readonly customerConsent: CustomerConsentStatus;
    readonly consentReceipt?: CustomerConsentVerification;
    readonly latestOrSoleOffer: 'not-proven';
    readonly chainGaps: boolean;
    readonly checkedAt: number;
    readonly checkpointIds: readonly string[];
    readonly witnessedBy: readonly string[];
    readonly diagnostics: readonly string[];
    readonly selected?: {
        readonly statement: JSONObject;
        readonly digest: string;
        readonly tariff: JSONObject;
        readonly currency: string;
        readonly elements: readonly JSONObject[];
        readonly rates?: {
            readonly currency: string;
            readonly energyPerKWh?: string;
            readonly flatFee?: string;
            readonly timePerHour?: string;
        };
    };
}

export interface SessionPricePolicy extends HistoricalMeterPolicy {
    readonly publicationPolicy?: WitnessPublicationPolicy;
    readonly consentPolicy?: CustomerConsentPolicy;
    readonly relatedCheckpoints?: readonly { readonly checkpoint: JSONValue; readonly operator: JSONValue }[];
}

/** Refuses a mandatory publication that is not proven; a price that fails is reported first, with its reason codes. */
export function verifySessionPriceEvidence(
    current: TrustContext | HistoricalTrustContext,
    value: JSONValue,
    request: SessionPriceRequest,
    policy: SessionPricePolicy = {},
    trace?: VerificationTrace,
): SessionPriceVerification {
    return traced(
        trace,
        'price.verify',
        () => priceReport(current, value, request, policy, true, trace),
        describePrice,
    );
}

/** Diagnostic report. A selected tariff may still lack required publication evidence. */
export function assessSessionPriceEvidence(
    current: TrustContext | HistoricalTrustContext,
    value: JSONValue,
    request: SessionPriceRequest,
    policy: SessionPricePolicy = {},
    trace?: VerificationTrace,
): SessionPriceVerification {
    return traced(
        trace,
        'price.assess',
        () => priceReport(current, value, request, policy, false, trace),
        describePrice,
    );
}

function describePrice(report: SessionPriceVerification): {
    result: 'valid' | 'invalid' | 'not-proven';
    evaluatedAt: number;
    inputDigest?: string;
    reasonCode?: POIErrorCode;
} {
    return {
        result: report.reasonCodes.length > 0 ? 'invalid' : report.applicability === 'bound' ? 'valid' : 'not-proven',
        evaluatedAt: report.checkedAt,
        inputDigest: report.selected?.digest,
        reasonCode: report.reasonCodes[0],
    };
}

function priceReport(
    current: TrustContext | HistoricalTrustContext,
    value: JSONValue,
    request: SessionPriceRequest,
    policy: SessionPricePolicy,
    strict: boolean,
    trace?: VerificationTrace,
): SessionPriceVerification {
    if (!(current instanceof TrustContext) && !(current instanceof HistoricalTrustContext))
        throw new POIError('Session prices require current local authorization', { code: 'TRUST_REQUIRED' });
    if (current instanceof HistoricalTrustContext) current.assertActive();
    const report = evaluateSessionPrice(current, value, request, policy, trace);
    if (current instanceof HistoricalTrustContext) current.assertActive();
    const checkpointPolicy = checkpointPolicyResult(policy, report.publication);
    const publicationCode =
        report.publication === 'missing'
            ? 'CHECKPOINT_MISSING'
            : report.publication === 'incomplete'
              ? 'CHECKPOINT_INCOMPLETE'
              : 'CHECKPOINT_INVALID';
    // The price comes first: a missed publication is named after it, as WWCP_POI3 refuses the price before it.
    const priceFailures: POIErrorCode[] = [];
    if (report.agreement === 'invalid') priceFailures.push('PRICE_AGREEMENT_INVALID');
    if (report.applicability === 'missing') priceFailures.push('PRICE_MISSING');
    if (report.applicability === 'ambiguous') priceFailures.push('PRICE_AMBIGUOUS');
    if (report.applicability === 'unsupported') priceFailures.push('PRICE_PROFILE_UNSUPPORTED');
    if (report.applicability === 'invalid') priceFailures.push('PRICE_INVALID');
    if (report.publicationBeforeStart === 'invalid') priceFailures.push('PRICE_PUBLICATION_INVALID');
    const reasonCodes: POIErrorCode[] = [ ...priceFailures ];
    if (report.customerConsent === 'invalid') reasonCodes.push('CONSENT_INVALID');
    if (!checkpointPolicy.satisfied) reasonCodes.push(publicationCode);
    // WWCP_POI3 (SessionPriceEvidence) adds it where its checks reach their end, a price selected, an unsupported profile
    // included, for requirePublication only.
    const reachedEnd = report.applicability === 'bound' || report.applicability === 'unbound' || report.applicability === 'unsupported';
    const diagnostics =
        policy.requirePublication === true && report.publication !== 'valid' && reachedEnd
            ? [...report.diagnostics, 'Required price publication evidence is incomplete']
            : report.diagnostics;

    trace?.record('price.signatures', report.signatures);
    trace?.record('price.agreement', report.agreement);
    trace?.record(
        'price.applicability',
        report.applicability === 'bound'
            ? 'valid'
            : report.applicability === 'unbound'
              ? 'not-proven'
              : report.applicability === 'missing'
                ? 'missing'
                : 'invalid',
        { evaluatedAt: request.chargingStarted, inputDigest: report.selected?.digest },
    );
    trace?.record('price.publication', report.publication === 'incomplete' ? 'not-proven' : report.publication, {
        reasonCode: checkpointPolicy.satisfied ? undefined : publicationCode,
    });
    trace?.record(
        'price.before-start',
        report.publicationBeforeStart === 'witnessed-before-signed-start' ? 'valid' : report.publicationBeforeStart,
    );
    trace?.record(
        'price.consent',
        report.customerConsent === 'not-proven' || report.customerConsent === 'invalid'
            ? report.customerConsent
            : 'valid',
    );
    if (strict && checkpointPolicy.required && !checkpointPolicy.satisfied && priceFailures.length === 0)
        throw new POIError('Required price publication evidence is ' + report.publication, { code: publicationCode });
    return { ...report, checkpointPolicy, diagnostics, reasonCodes: Object.freeze(reasonCodes) };
}

type PriceAssessment = Omit<SessionPriceVerification, 'checkpointPolicy' | 'reasonCodes'>;

type PriceAuthority = TrustContext | HistoricalTrustContext;
type PriceCandidate = VerifiedPrice & { tariff: JSONObject; price: JSONObject };

function validatePriceRequest(current: PriceAuthority, request: SessionPriceRequest, policy: SessionPricePolicy): void {
    const { chargingStarted, startDocumentSHA256 } = request;
    if (
        !Number.isFinite(chargingStarted) ||
        chargingStarted > current.evaluatedAt ||
        !isLowerHex(startDocumentSHA256, 32)
    )
        throw new POIError('Invalid original price context');

    const consent = policy.consentPolicy;
    if (
        (consent?.expectedEphemeralKeyThumbprint !== undefined &&
            !isLowerHex(consent.expectedEphemeralKeyThumbprint, 32)) ||
        (consent?.expectedReceiptSHA256 !== undefined && !isLowerHex(consent.expectedReceiptSHA256, 32))
    )
        throw new POIError('Invalid customer consent evaluation context', { code: 'INVALID_POLICY' });
    for (const item of policy.revocations ?? [])
        if (!Number.isFinite(item.invalidFrom))
            throw new POIError('Invalid compromise time', { code: 'INVALID_POLICY' });
}

// §14.4. Check all supplied signatures before checking which prices applied at the signed start.
function verifyPriceSignatures(
    evidence: SessionPriceEvidence,
    station: VerifiedChargingStation,
    now: number,
    policy: SessionPricePolicy,
): PriceStatement[] {
    const statements = evidence.priceStatements.map((item) => PriceStatement.parse(item));
    for (const statement of statements) {
        statement.verify(station.roamingNetwork.id, asText(station.operator['@id']), station.operatorSigningKeys);
        if (
            statement.signedAt > now ||
            (policy.revocations ?? []).some(
                (item) => item.keyId === statement.keyId && statement.signedAt >= item.invalidFrom,
            )
        )
            throw new POIError('Future/revoked CPO price signature', { code: 'PRICE_INVALID' });
    }
    return statements;
}

function verifyAssignment(
    value: JSONValue,
    station: VerifiedChargingStation,
    request: SessionPriceRequest,
    now: number,
    policy: SessionPricePolicy,
): SessionPriceAgreement {
    const agreement = SessionPriceAgreement.parse(value);
    agreement.verify(station);
    const { json, signedAt } = agreement;
    if (
        json['EVSEId'] !== request.evseId ||
        json['meterSerialNumber'] !== request.meterSerialNumber ||
        agreement.chargingStarted !== request.chargingStarted ||
        json['startDocumentSHA256'] !== request.startDocumentSHA256 ||
        signedAt > now ||
        policy.revocations?.some((item) => item.keyId === json['keyId'] && signedAt >= item.invalidFrom) === true
    )
        throw new POIError('Price assignment does not match this original session', {
            code: 'PRICE_AGREEMENT_INVALID',
        });
    return agreement;
}

function eligiblePrices(
    active: ReadonlyMap<string, VerifiedPrice>,
    tariffs: readonly JSONObject[],
    agreement?: SessionPriceAgreement,
): PriceCandidate[] {
    const candidates: PriceCandidate[] = [];
    for (const { statement, digest } of active.values()) {
        for (const price of statement.prices) {
            const tariff = tariffs.find((item) => item['@id'] === price['chargingTariffId']);
            if (tariff === undefined) continue;
            if (
                agreement !== undefined &&
                (digest !== agreement.json['priceStatementDigest'] ||
                    tariff['@id'] !== agreement.json['chargingTariffId'])
            )
                continue;
            candidates.push({ statement, digest, tariff, price });
        }
    }
    return candidates;
}

type CheckedCheckpoint = ReturnType<typeof verifyAuthorizedCheckpoint>;

// Related station checkpoints constrain the history, but cannot supply a missing price proof.
function priceCheckpoints(
    current: PriceAuthority,
    evidence: SessionPriceEvidence,
    policy: SessionPricePolicy,
    trace?: VerificationTrace,
): CheckedCheckpoint[] {
    const authorize = (entry: SessionPriceEvidence['checkpoints'][number]): CheckedCheckpoint =>
        verifyAuthorizedCheckpoint(current, Checkpoint.parse(entry.checkpoint), entry.operator, policy, trace);
    currentBudget()?.ensure('maxCheckpoints', evidence.checkpoints.length + (policy.relatedCheckpoints?.length ?? 0));
    const entries = evidence.checkpoints.map(authorize);
    const heads = new Map<string, string>();
    for (const { checkpoint } of [...entries, ...(policy.relatedCheckpoints ?? []).map(authorize)]) {
        const coordinate = `${checkpoint.epoch}:${checkpoint.sequence}`;
        if (heads.has(coordinate) && heads.get(coordinate) !== checkpoint.id)
            throw new POIError('Conflicting station/price checkpoint heads', { code: 'CHECKPOINT_CONFLICT' });
        heads.set(coordinate, checkpoint.id);
    }
    return entries;
}

function verifyPriceProof(
    raw: JSONValue,
    byId: ReadonlyMap<string, CheckedCheckpoint>,
    station: VerifiedChargingStation,
    digests: ReadonlySet<string>,
): { checked: CheckedCheckpoint; digest: string; after: string | undefined } {
    const proof = PriceStatementProof.parse(raw);
    const checked = byId.get(proof.checkpointId);
    if (checked === undefined) throw new POIError('Missing price checkpoint', { code: 'CHECKPOINT_MISSING' });
    const statement = proof.priceStatement;
    statement.verify(station.roamingNetwork.id, asText(station.operator['@id']), station.operatorSigningKeys);
    const digest = statement.digestHex();
    if (!digests.has(digest))
        throw new POIError('Price proof belongs to an unsupplied statement', { code: 'CHECKPOINT_INVALID' });
    proof.verify(checked.checkpoint);
    return { checked, digest, after: statement.after };
}

function verifyPriceInterval(after: Checkpoint, head: Checkpoint, entries: readonly CheckedCheckpoint[]): void {
    if (after.epoch !== head.epoch || after.sequence >= head.sequence)
        throw new POIError('Invalid checkpoint temporal order', { code: 'CHECKPOINT_LINE_INVALID' });
    verifyCheckpointLine(
        entries
            .map((entry) => entry.checkpoint)
            .filter((cp) => cp.epoch === after.epoch && cp.sequence >= after.sequence && cp.sequence <= head.sequence)
            .sort((a, b) => a.sequence - b.sequence),
    );
}

function checkPricePublication(
    review: PriceReview,
    selectedDigest: string,
    diagnostics: string[],
): Pick<PriceAssessment, 'publication' | 'checkpointIds' | 'witnessedBy'> {
    const { current, evidence, policy, station, digests, trace } = review;
    let publication: PriceAssessment['publication'] = 'missing';
    const checkpointIds: string[] = [];
    const witnessed = new Set<string>();
    if (evidence.priceProofs.length === 0 && evidence.checkpoints.length === 0)
        return { publication, checkpointIds, witnessedBy: [] };
    try {
        const entries = priceCheckpoints(current, evidence, policy, trace);
        const byId = new Map(entries.map((entry) => [entry.checkpoint.id, entry]));
        for (const raw of evidence.priceProofs) {
            const { checked, digest, after } = verifyPriceProof(raw, byId, station, digests);
            if (digest !== selectedDigest) continue;
            checkpointIds.push(checked.checkpoint.id);
            for (const name of checked.witnessedBy) witnessed.add(name);
            if (after === undefined) continue;
            const prior = byId.get(after)?.checkpoint;
            if (prior === undefined) {
                publication = 'incomplete';
                diagnostics.push('Missing checkpoint named by after-link');
                continue;
            }
            verifyPriceInterval(prior, checked.checkpoint, entries);
        }
        if (publication !== 'incomplete' && checkpointIds.length > 0) publication = 'valid';
    } catch (error) {
        currentBudget()?.poll();
        publication = 'invalid';
        diagnostics.push(error instanceof Error ? error.message : String(error));
    }
    return { publication, checkpointIds, witnessedBy: [...witnessed] };
}

// §§14.6 and 14.9. A party cannot provide independent evidence using another identifier for its own key.
function partyExclusions(
    proof: ChargingStationProof,
    evidence: SessionPriceEvidence,
    station: VerifiedChargingStation,
): { excludedKeyMaterial: string[]; excludedIdentities: string[] } {
    const operator = proof.roamingNetwork['operator'];
    const operatorJSON = isObject(operator) ? operator : {};
    const authorities = [
        operatorJSON,
        ...evidence.checkpoints.map((entry) => (isObject(entry.operator) ? entry.operator : {})),
    ];
    const partyKeys = [
        ...station.operatorSigningKeys,
        ...POIPublicKey.parseAll(station.operator['identityKeys'] ?? [], 'CPO identity keys'),
    ];
    for (const authority of authorities) {
        partyKeys.push(...POIPublicKey.parseAll(authority['identityKeys'] ?? [], 'RNO identity keys'));
        const certificates = Array.isArray(authority['signingKeyCertificates'])
            ? authority['signingKeyCertificates']
            : [];
        for (const certificate of certificates)
            if (isObject(certificate) && certificate['signingKey'] !== undefined)
                partyKeys.push(POIPublicKey.parse(certificate['signingKey']));
    }
    const excludedKeyMaterial = partyKeys.map((key) => toHex(key.key.thumbprint()));

    return {
        excludedKeyMaterial,
        excludedIdentities: [
            asText(station.operator['@id']),
            ...authorities.map((authority) => asText(authority['@id'])),
        ],
    };
}

function evaluateSessionPrice(
    current: PriceAuthority,
    value: JSONValue,
    request: SessionPriceRequest,
    policy: SessionPricePolicy,
    trace?: VerificationTrace,
): PriceAssessment {
    validatePriceRequest(current, request, policy);
    const evidence = parseSessionPriceEvidence(value);
    if (evidence.evseId !== request.evseId)
        throw new POIError('Price evidence belongs to another EVSE', { code: 'METER_IDENTITY_MISMATCH' });
    const proof = ChargingStationProof.parse(evidence.proof);
    const context = historicalOperatorContext(
        current,
        proof.roamingNetwork['operator'] ?? null,
        request.chargingStarted,
        trace,
    );
    const station = verifyChargingStation(context, evidence.proof, { evseId: request.evseId }, trace);
    const base = {
        station,
        publicationBeforeStart: 'not-proven' as const,
        customerConsent: 'not-proven' as const,
        latestOrSoleOffer: 'not-proven' as const,
        checkedAt: current.evaluatedAt,
        checkpointIds: [] as string[],
        witnessedBy: [] as string[],
    };
    const fail = (
        signatures: SessionPriceVerification['signatures'],
        applicability: SessionPriceVerification['applicability'],
        message: string,
    ): PriceAssessment => ({
        ...base,
        signatures,
        applicability,
        agreement: 'missing',
        publication: 'missing',
        chainGaps: false,
        diagnostics: [message],
    });
    if (evidence.priceStatements.length === 0) return fail('missing', 'missing', 'No signed price statement supplied');
    let statements: PriceStatement[];

    try {
        statements = verifyPriceSignatures(evidence, station, current.evaluatedAt, policy);
    } catch (error) {
        currentBudget()?.poll();
        return fail('invalid', 'invalid', error instanceof Error ? error.message : String(error));
    }
    let active: ReturnType<typeof verifyPriceStatements>;
    try {
        active = verifyPriceStatements(station, [...evidence.priceStatements], { at: request.chargingStarted });
    } catch (error) {
        currentBudget()?.poll();
        return fail('valid', 'invalid', error instanceof Error ? error.message : String(error));
    }
    // verifyPriceStatements has already checked each pair of adjacent sequences.
    // Index their links once, including separate chains for the pool, station and EVSE.
    const byDigest = new Map(statements.map(statement => [statement.digestHex(), statement]));
    const chainGaps = statements.some(statement => {
        if (statement.sequence === 0) return false;
        const previous = byDigest.get(statement.previous ?? '');
        return previous === undefined || !statement.follows(previous);
    });
    let agreement: SessionPriceAgreement | undefined;

    if (evidence.agreement !== undefined) {
        try {
            agreement = verifyAssignment(evidence.agreement, station, request, current.evaluatedAt, policy);
        } catch (error) {
            currentBudget()?.poll();
            return {
                ...fail('valid', 'invalid', error instanceof Error ? error.message : String(error)),
                agreement: 'invalid',
                chainGaps,
            };
        }
    }
    const tariffs = station.tariffs.get(request.evseId) ?? [];

    const eligible = eligiblePrices(active, tariffs, agreement);
    if (eligible.length !== 1)
        return {
            ...fail(
                'valid',
                eligible.length === 0 ? 'missing' : 'ambiguous',
                eligible.length === 0
                    ? 'No selected tariff/price is active at charging start'
                    : 'Competing price/tariff candidates need a signed selection',
            ),
            agreement: agreement === undefined ? 'missing' : 'invalid',
            chainGaps,
        };
    const selected = eligible[0];
    if (selected === undefined) throw new POIError('Missing selected price', { code: 'PRICE_MISSING' });

    return assessSelectedPrice(
        { current, evidence, request, policy, trace, proof, station, digests: new Set(byDigest.keys()) },
        selected,
        agreement,
        chainGaps,
    );
}

interface PriceReview {
    readonly current: PriceAuthority;
    readonly evidence: SessionPriceEvidence;
    readonly request: SessionPriceRequest;
    readonly policy: SessionPricePolicy;
    readonly trace: VerificationTrace | undefined;
    readonly proof: ChargingStationProof;
    readonly station: VerifiedChargingStation;
    readonly digests: ReadonlySet<string>;
}

// §14.9. A valid CPO assignment alone cannot establish consent by the customer.
function checkPriceConsent(
    review: PriceReview,
    selected: PriceCandidate,
    excludedKeyMaterial: readonly string[],
    agreement?: SessionPriceAgreement,
): CustomerConsentVerification | undefined {
    const { evidence, station, request, current, policy } = review;
    if (evidence.consentReceipt === undefined) return undefined;
    return verifyCustomerConsentReceipt(evidence.consentReceipt, station, {
        evseId: request.evseId,
        chargingStarted: request.chargingStarted,
        now: current.evaluatedAt,
        tariff: selected.tariff,
        statement: selected.statement,
        excludedKeyMaterial,
        ...(agreement === undefined ? {} : { chargingMode: asText(agreement.json['chargingMode']) }),
        ...(policy.revocations === undefined ? {} : { revocations: policy.revocations }),
        ...(policy.consentPolicy === undefined ? {} : { policy: policy.consentPolicy }),
    });
}

function assessSelectedPrice(
    review: PriceReview,
    selected: PriceCandidate,
    agreement: SessionPriceAgreement | undefined,
    chainGaps: boolean,
): PriceAssessment {
    const { current, evidence, request, policy, proof, station } = review;
    const diagnostics: string[] = [];
    const currency = requireString(selected.tariff, 'currency');
    const elements = requireArray(selected.price['elements'], 'Signed price elements').map((item) =>
        requireObject(item, 'A signed price element'),
    );
    const rates = grossRates(currency, elements);
    let applicability: SessionPriceVerification['applicability'] = agreement === undefined ? 'unbound' : 'bound';
    if (
        agreement !== undefined &&
        (agreement.json['pricingProfile'] !== GROSS_PRICE_PROFILES.get(asText(agreement.json['chargingMode'])) ||
            agreement.json['priceBinding'] !== 'fixed-at-start' ||
            rates === undefined)
    ) {
        applicability = 'unsupported';
        diagnostics.push(
            'EMP/contract terms, variable binding, unknown price profile or conditional elements are not established by this profile',
        );
    }

    const { publication, checkpointIds, witnessedBy } = checkPricePublication(review, selected.digest, diagnostics);
    const { excludedKeyMaterial, excludedIdentities } = partyExclusions(proof, evidence, station);
    const publicationWitnesses = verifyPricePublication(evidence.publicationReceipts, policy.publicationPolicy, {
        roamingNetworkId: station.roamingNetwork.id,
        evseId: request.evseId,
        statement: selected.statement,
        tariff: selected.tariff,
        chargingStarted: request.chargingStarted,
        now: current.evaluatedAt,
        checkpoints:
            publication === 'valid'
                ? evidence.checkpoints
                      .map((entry) => Checkpoint.parse(entry.checkpoint))
                      .filter((cp) => checkpointIds.includes(cp.id))
                : [],

        excludedKeyMaterial,
        excludedIdentities,
    });
    const consentVerification = checkPriceConsent(review, selected, excludedKeyMaterial, agreement);
    if (consentVerification?.status === 'invalid') diagnostics.push(consentVerification.detail);
    return {
        station,
        latestOrSoleOffer: 'not-proven',
        checkedAt: current.evaluatedAt,
        publicationWitnesses,
        publicationBeforeStart: publicationWitnesses.status,
        customerConsent: consentVerification?.status ?? 'not-proven',
        ...(consentVerification === undefined ? {} : { consentReceipt: consentVerification }),
        signatures: 'valid',
        applicability,
        agreement: agreement === undefined ? 'missing' : 'valid',
        publication,
        chainGaps,
        diagnostics,
        checkpointIds,
        witnessedBy,
        selected: {
            statement: selected.statement.json,
            digest: selected.digest,
            tariff: selected.tariff,
            currency,
            elements,
            ...(rates === undefined ||
            ![...GROSS_PRICE_PROFILES.values()].includes(asText(agreement?.json['pricingProfile']))
                ? {}
                : { rates }),
        },
    };
}
