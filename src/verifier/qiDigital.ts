/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
import { timeOf, toTimestamp } from '../common.ts';
import { POIError } from '../errors.ts';
import { parseJSON } from '../json/parse.ts';
import { get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import type { POIPublicKey } from '../keys.ts';
import { ignoringCase } from '../network/identifications.ts';
import { evseId } from '../network/poiJSON.ts';
import { RoamingNetwork } from '../network/roamingNetwork.ts';
import { trimmed } from '../network/versionTexts.ts';
import type { ChargingStationProof } from '../proofs/stationProof.ts';
import { TrustAnchor } from '../proofs/trustAnchor.ts';
import { TrustContext } from '../proofs/trustContext.ts';
import { DigitalCalibrationCertificate } from '../qidigital/calibrationCertificate.ts';
import { approvesQualitySystem, DigitalCertificateOfConformity } from '../qidigital/certificateOfConformity.ts';
import { DigitalDeclarationOfConformity } from '../qidigital/declarationOfConformity.ts';
import { PTBCalibrationCertificate } from '../qidigital/ptbCalibrationCertificate.ts';
import { idOf, sameId } from '../qidigital/json.ts';
import {
    bodyOf,
    chargingStationIdOf,
    effectiveChargingStationOf,
    effectiveEnergyMeterOf,
    entityId,
    laboratoryOf,
    manufacturerOf,
    networkIdOf,
    operatorIdOf,
    sameChargingStation,
    type QIDigitalNetworkSource,
} from '../qidigital/network.ts';
import { QIDigitalItem } from '../qidigital/parts.ts';
import { verifyChargingStation, type VerifiedChargingStation } from './chargingStation.ts';
import type { MeasurementKeySource } from './measurementKeys.ts';

export type QIDigitalDocumentKind =
    'certificateOfConformity' | 'declarationOfConformity' | 'calibrationCertificate' | 'ptbCalibrationCertificate';

export type QIDigitalTrustSource = 'roaming-network' | 'station-proof';

export type QIDigitalComplianceLevel = 'full-metrological-chain' | 'conformity-assessed' | 'calibrated' | 'partial';

export type ParsedQIDigitalDocument =
    | { readonly kind: 'certificateOfConformity'; readonly document: DigitalCertificateOfConformity }
    | { readonly kind: 'declarationOfConformity'; readonly document: DigitalDeclarationOfConformity }
    | { readonly kind: 'calibrationCertificate'; readonly document: DigitalCalibrationCertificate };

export interface VerifiedQIDigitalDocumentEntry {
    readonly kind: QIDigitalDocumentKind;
    readonly id: string;
    readonly digest: string;
    readonly issuerId: string;
    readonly keyId: string;
    readonly algorithm: string;
    readonly signedAt: number;
    readonly validUntil?: number;
    /** The signing keys of all its signatures, in their order: one, or two of an XML calibration certificate signed twice. */
    readonly keyIds: readonly string[];
}

export interface QIDigitalBundlePolicy {
    readonly requireTypeExamination?: boolean;
    readonly requireQualitySystemApproval?: boolean;
    readonly requireDeclarationOfConformity?: boolean;
    readonly requireCalibrationCertificate?: boolean;
    /** Default: true — every certificateId named by a declaration must be present in the bundle. */
    readonly requireCompleteDeclarationCertificates?: boolean;
    /** Default: true — every calibration certificate must pass all stated measurement conformity checks. */
    readonly requirePassingCalibration?: boolean;
    /** Default: true — the calibration laboratory of every calibration certificate names an accreditation for its item, valid when it was signed. */
    readonly requireAccreditedCalibration?: boolean;
    /** Default: true — every calibration certificate must not be due for recalibration at evaluation time. */
    readonly requireNotDueForRecalibration?: boolean;
    /** Caller-authorized signing key compromises, never read from the documents themselves. */
    readonly revocations?: readonly { readonly keyId: string; readonly invalidFrom: number }[];
}

export interface VerifyQIDigitalBundleBaseRequest {
    readonly documents: readonly (JSONValue | string)[];
    /** The XML calibration certificates of the PTB (concepts/QIDigital.md 3.4), each its text as it is given; checked after the JSON documents. */
    readonly xmlDocuments?: readonly string[];
    readonly at?: number | Date | string;
    readonly chargingStationOperatorId?: string;
    readonly chargingStationId?: string;
    readonly evseId?: string;
    readonly meterSource?: MeasurementKeySource;
    readonly meterId?: string;
    readonly policy?: QIDigitalBundlePolicy;
}

export type VerifyQIDigitalBundleRequest =
    | (VerifyQIDigitalBundleBaseRequest & {
          readonly network: RoamingNetwork;
      })
    | (VerifyQIDigitalBundleBaseRequest & {
          readonly station: VerifiedChargingStation;
      })
    | (VerifyQIDigitalBundleBaseRequest & {
          readonly trust: TrustAnchor | TrustContext | JSONValue;
          readonly stationProof: ChargingStationProof | JSONValue;
      });

export interface VerifiedQIDigitalBundle {
    readonly roamingNetworkId: string;
    readonly trustSource: QIDigitalTrustSource;
    readonly at: number;
    readonly validUntil?: number;
    readonly targetItem?: QIDigitalItem;
    readonly complianceLevel: QIDigitalComplianceLevel;
    readonly certificatesOfConformity: readonly DigitalCertificateOfConformity[];
    readonly declarationsOfConformity: readonly DigitalDeclarationOfConformity[];
    readonly calibrationCertificates: readonly DigitalCalibrationCertificate[];
    readonly ptbCalibrationCertificates: readonly PTBCalibrationCertificate[];
    readonly documents: readonly VerifiedQIDigitalDocumentEntry[];
}

function toJSONObject(input: JSONValue | string): JSONObject {
    const parsed = typeof input === 'string' ? parseJSON(input) : input;

    if (!isObject(parsed)) throw new POIError('A QI-Digital document must be a JSON object!', { code: 'QI_DOCUMENT_INVALID' });

    return parsed;
}

/**
 * Extracts the sorted distinct `ConformityAssessmentBody` identifications referenced across the given QI-Digital JSON
 * documents, for requesting `?conformityAssessmentBodyIds=` on charging station proofs (SPECIFICATION.md 8.4 & 14.10).
 * The calibration laboratories of calibration certificates are no bodies: `qiDigitalLaboratoryIds` gives them.
 */
export function qiDigitalBodyIds(documents: readonly (JSONValue | string)[]): string[] {
    const byKey = new Map<string, string>();

    const add = (candidate: JSONValue | undefined): void => {
        if (typeof candidate !== 'string') return;
        const normalized = idOf(candidate);
        if (normalized === undefined) return;
        const key = ignoringCase(normalized);
        if (!byKey.has(key)) byKey.set(key, normalized);
    };

    for (const raw of documents) {
        const json = toJSONObject(raw);

        add(get(json, 'conformityAssessmentBodyId'));

        const notifiedBodies = get(json, 'notifiedBodies');
        if (isArray(notifiedBodies))
            for (const entry of notifiedBodies) if (isObject(entry)) add(get(entry, 'conformityAssessmentBodyId'));
    }

    return [...byKey.values()].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
}

/**
 * Extracts the sorted distinct `CalibrationLaboratory` identifications the given calibration certificates name, the JSON
 * documents by their `calibrationLaboratoryId`, the XML calibration certificates of the PTB that read by their
 * laboratory, for requesting `?calibrationLaboratoryIds=` on charging station proofs (`RequiredCalibrationLaboratoryIds`).
 */
export function qiDigitalLaboratoryIds(
    documents: readonly (JSONValue | string)[],
    xmlDocuments: readonly string[] = [],
): string[] {
    const ids = new Set<string>();

    for (const raw of documents) {
        const candidate = get(toJSONObject(raw), 'calibrationLaboratoryId');
        const id = typeof candidate === 'string' ? idOf(candidate) : undefined;
        if (id !== undefined) ids.add(id);
    }

    for (const xml of xmlDocuments) {
        try {
            ids.add(PTBCalibrationCertificate.parse(xml).calibrationLaboratoryId);
        } catch {
            // An XML calibration certificate that does not read names no laboratory.
        }
    }

    return [...ids].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
}

/**
 * Parses one QI-Digital JSON document polymorphically by its `@context` (SPECIFICATION.md 14.10).
 */
export function parseQIDigitalDocument(value: JSONValue | string): ParsedQIDigitalDocument {
    const json = toJSONObject(value);
    const context = get(json, '@context');
    const text = typeof context === 'string' ? context : '';

    if (text === DigitalCertificateOfConformity.CONTEXT)
        return { kind: 'certificateOfConformity', document: DigitalCertificateOfConformity.parse(json) };

    if (text === DigitalDeclarationOfConformity.CONTEXT)
        return { kind: 'declarationOfConformity', document: DigitalDeclarationOfConformity.parse(json) };

    if (text === DigitalCalibrationCertificate.CONTEXT)
        return { kind: 'calibrationCertificate', document: DigitalCalibrationCertificate.parse(json) };

    throw new POIError(`Unknown or missing QI-Digital JSON-LD context '${text}'!`, { code: 'QI_DOCUMENT_INVALID' });
}

function minTime(left: number | undefined, right: number | undefined): number | undefined {
    if (left !== undefined && right !== undefined) return Math.min(left, right);
    return left ?? right;
}

function isKeyRevoked(
    revocations: readonly { readonly keyId: string; readonly invalidFrom: number }[] | undefined,
    keyId: string,
    signedAt: number,
    at: number,
): boolean {
    if (revocations === undefined) return false;

    const cutoff = Math.max(signedAt, at);
    return revocations.some(entry => entry.keyId === keyId && entry.invalidFrom <= cutoff);
}

function findBodySigningKey(source: QIDigitalNetworkSource, bodyId: string, keyId: string): POIPublicKey | undefined {
    return bodyOf(source, bodyId)?.signingKeys.find(key => key.id === keyId);
}

function findLaboratorySigningKey(source: QIDigitalNetworkSource, laboratoryId: string, keyId: string): POIPublicKey | undefined {
    return laboratoryOf(source, laboratoryId)?.signingKeys.find(key => key.id === keyId);
}

function findManufacturerSigningKey(
    source: QIDigitalNetworkSource,
    isStation: boolean,
    manufacturerId: string,
    keyId: string,
): POIPublicKey | undefined {
    return manufacturerOf(source, isStation ? 'chargingStation' : 'energyMeter', manufacturerId)?.signingKeys.find(
        key => key.id === keyId,
    );
}

function sameItemIdentity(left: QIDigitalItem, right: QIDigitalItem): boolean {
    if (left.type !== right.type) return false;

    if (left.type === 'ChargingStation') {
        const leftCs = chargingStationIdOf(left.id);
        const rightCs = chargingStationIdOf(right.id);
        return leftCs !== undefined && rightCs !== undefined && sameChargingStation(leftCs, rightCs);
    }

    return sameId(left.id, right.id);
}

function resolveCanonicalItem(source: QIDigitalNetworkSource, item: QIDigitalItem): QIDigitalItem {
    if (item.type === 'ChargingStation') {
        const parsed = chargingStationIdOf(item.id);
        const station = parsed === undefined ? undefined : effectiveChargingStationOf(source, parsed);
        return station === undefined ? item : QIDigitalItem.ofChargingStation(station);
    }

    const meter = effectiveEnergyMeterOf(source, item.id);
    return meter === undefined ? item : QIDigitalItem.ofEnergyMeter(meter);
}

const objectsOf = (value: JSONValue | undefined): JSONObject[] => (isArray(value) ? value.filter(isObject) : []);

const invalidEVSE = (text: string | undefined): POIError =>
    new POIError(`Invalid EVSE identification '${text ?? ''}'!`, { code: 'QI_TARGET_MISMATCH' });

/**
 * The charging station or energy meter the request selects. An EVSE, a charging station and their operator are compared as
 * `EVSE_Id`, `ChargingStation_Id` and `ChargingStationOperator_Id` compare them: `DEGEFE21` is `DE*GEF*E2*1`.
 */
function resolveTargetItem(
    source: QIDigitalNetworkSource,
    request: VerifyQIDigitalBundleBaseRequest,
    calibrations: readonly { readonly item: QIDigitalItem }[],
): QIDigitalItem | undefined {
    const operatorIdText =
        request.chargingStationOperatorId === undefined ? undefined : trimmed(request.chargingStationOperatorId);
    const selectedOperatorId = operatorIdText === undefined ? undefined : operatorIdOf(operatorIdText);

    // Read before anything is looked for, also where nothing else selects a target. Only a roaming network has operators to
    // choose from: with the proof of a charging station none counts.
    if (
        source instanceof RoamingNetwork &&
        operatorIdText !== undefined &&
        operatorIdText.length > 0 &&
        selectedOperatorId === undefined
    )
        throw new POIError(`Invalid charging station operator identification '${request.chargingStationOperatorId ?? ''}'!`, {
            code: 'QI_TARGET_MISMATCH',
        });

    const hasSelector =
        request.chargingStationId !== undefined ||
        request.evseId !== undefined ||
        request.meterSource !== undefined ||
        request.meterId !== undefined;

    if (!hasSelector) {
        const [first] = calibrations;
        if (first === undefined) return undefined;

        for (let i = 1; i < calibrations.length; i++) {
            const current = calibrations[i];
            if (current !== undefined && !sameItemIdentity(first.item, current.item))
                throw new POIError('All calibration certificates in a bundle must refer to the same equipment item!', {
                    code: 'QI_TARGET_MISMATCH',
                });
        }

        return resolveCanonicalItem(source, first.item);
    }

    const meterSource: MeasurementKeySource =
        request.meterSource ??
        (request.evseId !== undefined ? 'evse-meter' : request.meterId !== undefined ? 'station-meter' : 'charging-station');

    const evseIdText = request.evseId === undefined ? undefined : trimmed(request.evseId);
    const stationIdText = request.chargingStationId === undefined ? undefined : trimmed(request.chargingStationId);
    const meterIdText = request.meterId === undefined ? undefined : trimmed(request.meterId);
    const evseKey = evseIdText === undefined ? undefined : evseId(evseIdText)?.key;
    const isSelectedEVSE = (evse: JSONObject): boolean => evseKey !== undefined && evseId(entityId(evse))?.key === evseKey;

    if (meterSource === 'evse-meter' && (evseIdText === undefined || evseIdText.length === 0))
        throw new POIError('Selecting an EVSE meter requires an EVSEId!', { code: 'QI_TARGET_MISMATCH' });

    if (meterSource === 'charging-station' && meterIdText !== undefined && meterIdText.length > 0)
        throw new POIError("meterId cannot be combined with meterSource 'charging-station'!", { code: 'QI_TARGET_MISMATCH' });

    let stationJSON: JSONObject | undefined;
    let evseJSON: JSONObject | undefined;

    if (source instanceof RoamingNetwork) {
        const operators = objectsOf(get(source.effectiveContent, 'chargingStationOperators'));

        if (evseIdText !== undefined && evseIdText.length > 0) {
            if (evseKey === undefined) throw invalidEVSE(request.evseId);

            for (const operator of operators) {
                if (operatorIdText !== undefined && operatorIdOf(entityId(operator)) !== selectedOperatorId) continue;
                for (const pool of objectsOf(get(operator, 'chargingPools')))
                    for (const cs of objectsOf(get(pool, 'chargingStations'))) {
                        const foundEvse = objectsOf(get(cs, 'EVSEs')).find(isSelectedEVSE);
                        if (foundEvse !== undefined) {
                            stationJSON = cs;
                            evseJSON = foundEvse;
                            break;
                        }
                    }
                if (evseJSON !== undefined) break;
            }

            if (stationJSON === undefined || evseJSON === undefined)
                throw new POIError(`The EVSE '${evseIdText}' is unknown in the roaming network '${source.id}'!`, {
                    code: 'QI_TARGET_MISMATCH',
                });

            if (stationIdText !== undefined && stationIdText.length > 0) {
                const reqCs = chargingStationIdOf(stationIdText);
                const actCs = chargingStationIdOf(entityId(stationJSON));
                if (reqCs === undefined || actCs === undefined || !sameChargingStation(reqCs, actCs))
                    throw new POIError(
                        `The EVSE '${evseIdText}' belongs to charging station '${entityId(stationJSON)}', not '${stationIdText}'!`,
                        { code: 'QI_TARGET_MISMATCH' },
                    );
            }
        } else if (stationIdText !== undefined && stationIdText.length > 0) {
            const parsedCs = chargingStationIdOf(stationIdText);
            if (parsedCs === undefined)
                throw new POIError(`Invalid charging station identification '${request.chargingStationId ?? ''}'!`, {
                    code: 'QI_TARGET_MISMATCH',
                });
            stationJSON =
                selectedOperatorId === undefined || selectedOperatorId === parsedCs.operatorId
                    ? effectiveChargingStationOf(source, parsedCs)
                    : undefined;
            if (stationJSON === undefined)
                throw new POIError(`The charging station '${stationIdText}' is unknown in the roaming network '${source.id}'!`, {
                    code: 'QI_TARGET_MISMATCH',
                });
        } else {
            throw new POIError('Selecting a target equipment item requires an EVSEId or a ChargingStationId!', {
                code: 'QI_TARGET_MISMATCH',
            });
        }
    } else {
        stationJSON = source.chargingStation;
        const actualCsText = entityId(stationJSON);

        if (stationIdText !== undefined && stationIdText.length > 0) {
            const reqCs = chargingStationIdOf(stationIdText);
            const actCs = chargingStationIdOf(actualCsText);
            if (reqCs === undefined || actCs === undefined || !sameChargingStation(reqCs, actCs))
                throw new POIError(`The verified station proof is for '${actualCsText}', not '${stationIdText}'!`, {
                    code: 'QI_TARGET_MISMATCH',
                });
        }

        if (evseIdText !== undefined && evseIdText.length > 0) {
            if (evseKey === undefined) throw invalidEVSE(request.evseId);
            evseJSON = source.evses.find(isSelectedEVSE);
            if (evseJSON === undefined)
                throw new POIError(`The EVSE '${evseIdText}' is unknown at the charging station '${actualCsText}'!`, {
                    code: 'QI_TARGET_MISMATCH',
                });
        }
    }

    const resolvedStationText = entityId(stationJSON);

    if (meterSource === 'evse-meter') {
        const resolvedEvse = evseJSON;
        if (resolvedEvse === undefined)
            throw new POIError('Selecting an EVSE meter requires an EVSEId!', { code: 'QI_TARGET_MISMATCH' });
        const evseMeter = get(resolvedEvse, 'energyMeter');
        if (!isObject(evseMeter))
            throw new POIError(`The EVSE '${entityId(resolvedEvse)}' has no embedded energy meter!`, {
                code: 'QI_TARGET_MISMATCH',
            });
        if (meterIdText !== undefined && meterIdText.length > 0 && !sameId(entityId(evseMeter), meterIdText))
            throw new POIError(
                `The energy meter '${entityId(evseMeter)}' of the EVSE '${entityId(resolvedEvse)}' does not match the requested meter '${meterIdText}'!`,
                { code: 'QI_TARGET_MISMATCH' },
            );
        return QIDigitalItem.ofEnergyMeter(evseMeter);
    }

    if (meterSource === 'station-meter') {
        const stationMeters = objectsOf(get(stationJSON, 'energyMeters'));
        if (stationMeters.length === 0)
            throw new POIError(`The charging station '${resolvedStationText}' has no station-level energy meters!`, {
                code: 'QI_TARGET_MISMATCH',
            });
        if (meterIdText !== undefined && meterIdText.length > 0) {
            const selected = stationMeters.find(candidate => sameId(entityId(candidate), meterIdText));
            if (selected === undefined)
                throw new POIError(
                    `The charging station '${resolvedStationText}' has no station-level energy meter '${meterIdText}'!`,
                    { code: 'QI_TARGET_MISMATCH' },
                );
            return QIDigitalItem.ofEnergyMeter(selected);
        }
        const [single] = stationMeters;
        if (single === undefined || stationMeters.length > 1)
            throw new POIError(
                `The charging station '${resolvedStationText}' has multiple station-level energy meters; specify meterId!`,
                { code: 'QI_TARGET_MISMATCH' },
            );
        return QIDigitalItem.ofEnergyMeter(single);
    }

    return QIDigitalItem.ofChargingStation(stationJSON);
}

/**
 * Verifies a bundle of QI-Digital metrological documents (`D-CoC`, `DDoC`, `DCC`) against a `RoamingNetwork`, an
 * already-verified `VerifiedChargingStation`, or a `(TrustAnchor | TrustContext, ChargingStationProof)` pair
 * (SPECIFICATION.md section 14.10; concepts/QIDigital.md).
 */
export function verifyQIDigitalBundle(request: VerifyQIDigitalBundleRequest, trace?: VerificationTrace): VerifiedQIDigitalBundle {
    return traced(
        trace,
        'qi.bundle',
        () => verifyBundle(request, trace),
        bundle => ({
            evaluatedAt: bundle.at,
            counted: bundle.documents.length,
        }),
    );
}

function resolveBundleSource(
    request: VerifyQIDigitalBundleRequest,
    trace?: VerificationTrace,
): {
    source: QIDigitalNetworkSource;
    trustSource: QIDigitalTrustSource;
    at: number;
    validUntil: number | undefined;
} {
    let source: QIDigitalNetworkSource;
    let trustSource: QIDigitalTrustSource;
    let at: number;
    let validUntil: number | undefined;

    if ('network' in request) {
        source = request.network;
        trustSource = 'roaming-network';
        at = timeOf(request.at);
        validUntil = undefined;
    } else if ('station' in request) {
        source = request.station;
        trustSource = 'station-proof';
        at = request.at === undefined ? request.station.verification.at : timeOf(request.at);
        validUntil = request.station.verification.validUntil;
    } else {
        const authority =
            typeof request.trust === 'string'
                ? TrustAnchor.parse(request.trust)
                : request.trust instanceof TrustAnchor || request.trust instanceof TrustContext
                  ? request.trust
                  : TrustAnchor.fromJSON(request.trust);
        const evalAt =
            authority instanceof TrustContext
                ? request.at === undefined
                    ? authority.evaluatedAt
                    : timeOf(request.at)
                : timeOf(request.at);
        const station = verifyChargingStation(
            authority,
            request.stationProof,
            {
                at: evalAt,
                ...(request.chargingStationId !== undefined ? { chargingStationId: request.chargingStationId } : {}),
                ...(request.evseId !== undefined ? { evseId: request.evseId } : {}),
            },
            trace,
        );
        source = station;
        trustSource = 'station-proof';
        at = evalAt;
        validUntil = station.verification.validUntil;
    }

    return { source, trustSource, at, validUntil };
}

const documentNames: Record<QIDigitalDocumentKind, string> = {
    certificateOfConformity: 'certificate of conformity',
    declarationOfConformity: 'declaration of conformity',
    calibrationCertificate: 'calibration certificate',
    ptbCalibrationCertificate: 'XML calibration certificate',
};

// All document types share the signature and local revocation checks.
// The issuer and the end of validity depend on the kind of document.
function verifyDocument(
    parsed: ParsedQIDigitalDocument,
    source: QIDigitalNetworkSource,
    at: number,
    policy?: QIDigitalBundlePolicy,
): VerifiedQIDigitalDocumentEntry {
    const { document, kind } = parsed;
    if (parsed.kind === 'calibrationCertificate')
        parsed.document.verify(source, at, policy?.requireAccreditedCalibration ?? true);
    else parsed.document.verify(source, at);

    const signature = document.signature;
    if (signature === undefined) throw new POIError(`${document.documentText} is not signed!`, { code: 'QI_DOCUMENT_INVALID' });

    if (isKeyRevoked(policy?.revocations, signature.keyId, signature.signedAt, at))
        throw new POIError(`The signing key '${signature.keyId}' of ${document.issuerText} has been revoked!`, {
            code: 'KEY_REVOKED',
        });

    const { keyId, algorithm, signedAt } = signature;
    let issuerId: string;
    let validUntil: number | undefined;
    switch (kind) {
        case 'certificateOfConformity':
            issuerId = document.conformityAssessmentBodyId;
            validUntil = minTime(document.validUntil, findBodySigningKey(source, issuerId, keyId)?.notAfter);
            break;
        case 'declarationOfConformity':
            issuerId = document.model.manufacturerId;
            validUntil = findManufacturerSigningKey(
                source,
                document.model.type === 'ChargingStationModel',
                issuerId,
                keyId,
            )?.notAfter;
            break;
        case 'calibrationCertificate': {
            const requirePassingCalibration = policy?.requirePassingCalibration ?? true;
            const requireNotDueForRecalibration = policy?.requireNotDueForRecalibration ?? true;
            if (requirePassingCalibration && !document.passes)
                throw new POIError(
                    `The digital calibration certificate '${document.id}' does not pass all stated measurement conformity checks!`,
                    { code: 'CALIBRATION_FAILED' },
                );

            if (requireNotDueForRecalibration && document.isDueAt(at))
                throw new POIError(
                    `The digital calibration certificate '${document.id}' is due for recalibration at ${toTimestamp(at)}!`,
                    { code: 'CALIBRATION_EXPIRED' },
                );

            issuerId = document.calibrationLaboratoryId;
            const key = findLaboratorySigningKey(source, issuerId, keyId);
            validUntil = minTime(requireNotDueForRecalibration ? document.recalibrationDue : undefined, key?.notAfter);
            break;
        }
    }

    return {
        kind,
        id: document.id,
        digest: document.digest,
        issuerId,
        keyId,
        algorithm,
        signedAt,
        ...(validUntil !== undefined ? { validUntil } : {}),
        keyIds: [keyId],
    };
}

// An XML calibration certificate of the PTB: verified with all its signatures, then the local revocations, its
// conformities and its recalibration; valid until it is due and no key of it is any more.
function verifyXMLDocument(
    ptb: PTBCalibrationCertificate,
    source: QIDigitalNetworkSource,
    at: number,
    policy?: QIDigitalBundlePolicy,
    trace?: VerificationTrace,
): VerifiedQIDigitalDocumentEntry {
    const signingKeys = ptb.verify(source, at, policy?.requireAccreditedCalibration ?? true, trace);
    const context = { inputDigest: ptb.digest, signedAt: ptb.signedAt, evaluatedAt: at };

    for (const key of signingKeys)
        traced(
            trace,
            'qi.ptb.revocation',
            () => {
                if (isKeyRevoked(policy?.revocations, key.id, ptb.issueDateEnd, at))
                    throw new POIError(`The signing key '${key.id}' of ${ptb.issuerText} has been revoked!`, {
                        code: 'KEY_REVOKED',
                    });
            },
            undefined,
            { ...context, keyId: key.id },
        );

    traced(
        trace,
        'qi.ptb.conformity',
        () => {
            const passes = ptb.passes;
            if (!passes && (policy?.requirePassingCalibration ?? true))
                throw new POIError(`The XML calibration certificate '${ptb.id}' does not pass all stated conformity checks!`, {
                    code: 'CALIBRATION_FAILED',
                });
            return passes;
        },
        passes => (passes ? {} : { result: 'ignored', reasonCode: 'CALIBRATION_FAILED' }),
        context,
    );

    const requireNotDueForRecalibration = policy?.requireNotDueForRecalibration ?? true;
    traced(
        trace,
        'qi.ptb.recalibration',
        () => {
            const due = ptb.isDueAt(at);
            if (requireNotDueForRecalibration && due)
                throw new POIError(
                    `The XML calibration certificate '${ptb.id}' is due for recalibration at ${toTimestamp(at)}!`,
                    { code: 'CALIBRATION_EXPIRED' },
                );
            return due;
        },
        due =>
            due
                ? { result: 'ignored', reasonCode: 'CALIBRATION_EXPIRED' }
                : ptb.recalibrationDueAt === undefined
                  ? { result: 'not-applicable' }
                  : {},
        context,
    );

    let validUntil = requireNotDueForRecalibration ? ptb.recalibrationDueAt : undefined;
    for (const key of signingKeys) validUntil = minTime(validUntil, key.notAfter);

    const [first] = signingKeys;
    const [signed] = ptb.signatures;

    return {
        kind: 'ptbCalibrationCertificate',
        id: ptb.id,
        digest: ptb.digest,
        issuerId: ptb.calibrationLaboratoryId,
        keyId: first?.id ?? '',
        algorithm: signed?.signatureMethod ?? '',
        signedAt: ptb.signedAt,
        ...(validUntil !== undefined ? { validUntil } : {}),
        keyIds: signingKeys.map(key => key.id),
    };
}

/** A calibration certificate of either form, with the item it is for. */
interface CalibratedItem {
    readonly item: QIDigitalItem;
    readonly text: string;
    readonly healthy: boolean;
}

function checkDeclarations(
    declarations: readonly DigitalDeclarationOfConformity[],
    certificates: readonly DigitalCertificateOfConformity[],
    requireCompleteDeclarationCertificates: boolean,
): void {
    // Cross-check every declaration against its referenced certificates of conformity.
    for (const decl of declarations)
        for (const nb of decl.notifiedBodies) {
            if (nb.certificateId === undefined) continue;

            const matchedCert = certificates.find(cert => sameId(cert.id, nb.certificateId));
            if (matchedCert === undefined) {
                if (requireCompleteDeclarationCertificates)
                    throw new POIError(
                        `The certificate of conformity '${nb.certificateId}' named by ${decl.documentText} is missing from the bundle!`,
                        { code: 'QI_DOCUMENT_MISSING' },
                    );
                continue;
            }

            decl.verifyCertificate(matchedCert);
        }
}

function assessConformity(
    certificates: readonly DigitalCertificateOfConformity[],
    declarations: readonly DigitalDeclarationOfConformity[],
    calibrations: readonly CalibratedItem[],
    targetItem: QIDigitalItem | undefined,
    policy?: QIDigitalBundlePolicy,
): QIDigitalComplianceLevel {
    const hasModelDCoC = certificates.some(cert => cert.model !== undefined);
    const hasStandaloneModel = certificates.some(cert => cert.module === 'F' || cert.module === 'F1' || cert.module === 'G');
    const hasQualitySystemDCoC = certificates.some(cert => approvesQualitySystem(cert.module));
    const hasDDoC = declarations.length > 0;
    const hasDCC = calibrations.length > 0;

    if (policy?.requireTypeExamination === true && !hasModelDCoC)
        throw new POIError(
            'Policy requires a model type-examination or product-verification certificate of conformity (module B, F, F1 or G)!',
            { code: 'QI_DOCUMENT_MISSING' },
        );

    if (policy?.requireQualitySystemApproval === true && !hasQualitySystemDCoC)
        throw new POIError(
            'Policy requires a manufacturer quality-system certificate of conformity (module D, D1, E, E1, H or H1)!',
            { code: 'QI_DOCUMENT_MISSING' },
        );

    if (policy?.requireDeclarationOfConformity === true && !hasDDoC)
        throw new POIError('Policy requires a digital EU declaration of conformity!', { code: 'QI_DOCUMENT_MISSING' });

    if (policy?.requireCalibrationCertificate === true && !hasDCC)
        throw new POIError('Policy requires a digital calibration certificate!', { code: 'QI_DOCUMENT_MISSING' });

    const fullConformity = hasDDoC && hasModelDCoC && (hasQualitySystemDCoC || hasStandaloneModel);
    if (targetItem !== undefined && hasDCC && fullConformity && calibrations.every(calibrated => calibrated.healthy))
        return 'full-metrological-chain';
    if (hasDDoC && (hasModelDCoC || hasQualitySystemDCoC)) return 'conformity-assessed';
    return hasDCC ? 'calibrated' : 'partial';
}

function verifyBundle(request: VerifyQIDigitalBundleRequest, trace?: VerificationTrace): VerifiedQIDigitalBundle {
    const xmlDocuments = request.xmlDocuments ?? [];

    if (request.documents.length === 0 && xmlDocuments.length === 0)
        throw new POIError('A QI-Digital bundle requires at least one document!', { code: 'QI_DOCUMENT_MISSING' });

    const policy = request.policy;
    for (const field of [
        'requireTypeExamination',
        'requireQualitySystemApproval',
        'requireDeclarationOfConformity',
        'requireCalibrationCertificate',
        'requireCompleteDeclarationCertificates',
        'requirePassingCalibration',
        'requireNotDueForRecalibration',
        'requireAccreditedCalibration',
    ] as const) {
        if (policy?.[field] !== undefined && typeof policy[field] !== 'boolean')
            throw new POIError(`Invalid QI-Digital policy flag '${field}'`, { code: 'INVALID_POLICY' });
    }
    for (const entry of policy?.revocations ?? [])
        if (!Number.isFinite(entry.invalidFrom))
            throw new POIError('Invalid QI-Digital compromise time', { code: 'INVALID_POLICY' });

    const authority = resolveBundleSource(request, trace);
    const { source, trustSource, at } = authority;
    if (!Number.isFinite(at)) throw new POIError('Invalid QI-Digital evaluation time', { code: 'INVALID_TIME' });
    let validUntil = authority.validUntil;
    const seenIds = new Set<string>();
    const certificates: DigitalCertificateOfConformity[] = [];
    const declarations: DigitalDeclarationOfConformity[] = [];
    const calibrations: DigitalCalibrationCertificate[] = [];
    const ptbCalibrations: PTBCalibrationCertificate[] = [];
    const seenPTBIds = new Set<string>();
    const entries: VerifiedQIDigitalDocumentEntry[] = [];

    for (const raw of request.documents) {
        currentBudget()?.poll();
        const parsed = parseQIDigitalDocument(raw);
        const uniqueKey = `${parsed.kind}:${ignoringCase(parsed.document.id)}`;
        if (seenIds.has(uniqueKey))
            throw new POIError(`Duplicate QI-Digital ${documentNames[parsed.kind]} '${parsed.document.id}' in bundle!`, {
                code: 'QI_DOCUMENT_INVALID',
            });
        seenIds.add(uniqueKey);

        const entry = verifyDocument(parsed, source, at, policy);
        validUntil = minTime(validUntil, entry.validUntil);
        entries.push(entry);
        switch (parsed.kind) {
            case 'certificateOfConformity':
                certificates.push(parsed.document);
                break;
            case 'declarationOfConformity':
                declarations.push(parsed.document);
                break;
            case 'calibrationCertificate':
                calibrations.push(parsed.document);
                break;
        }
        trace?.record('qi.document', 'valid', {
            inputDigest: entry.digest,
            keyId: entry.keyId,
            signedAt: entry.signedAt,
            evaluatedAt: at,
        });
    }

    // Then the XML calibration certificates of the PTB, in their order (concepts/QIDigital.md 3.4 and 5).
    for (const xml of xmlDocuments) {
        currentBudget()?.poll();
        const ptb = traced(
            trace,
            'qi.ptb.parse',
            () => {
                const certificate = PTBCalibrationCertificate.parse(xml);
                const uniqueKey = ignoringCase(certificate.id);
                if (seenPTBIds.has(uniqueKey))
                    throw new POIError(`Duplicate QI-Digital XML calibration certificate '${certificate.id}' in bundle!`, {
                        code: 'QI_DOCUMENT_INVALID',
                    });
                seenPTBIds.add(uniqueKey);
                return certificate;
            },
            certificate => ({ inputDigest: certificate.digest, signedAt: certificate.signedAt }),
        );

        const entry = verifyXMLDocument(ptb, source, at, policy, trace);
        validUntil = minTime(validUntil, entry.validUntil);
        entries.push(entry);
        ptbCalibrations.push(ptb);
        trace?.record('qi.document', 'valid', {
            inputDigest: entry.digest,
            keyId: entry.keyId,
            signedAt: entry.signedAt,
            evaluatedAt: at,
        });
    }

    // Every calibration certificate of either form, with the item it is for.
    const calibratedItems: CalibratedItem[] = [
        ...calibrations.map(cal => ({
            item: cal.item,
            text: `The digital calibration certificate '${cal.id}'`,
            healthy: cal.passes && !cal.isDueAt(at),
        })),
        ...ptbCalibrations.map(ptb => ({
            item: ptb.item,
            text: `The XML calibration certificate '${ptb.id}'`,
            healthy: ptb.passes && !ptb.isDueAt(at),
        })),
    ];

    checkDeclarations(declarations, certificates, policy?.requireCompleteDeclarationCertificates ?? true);
    const targetItem = traced(
        trace,
        'qi.target',
        () => {
            const target = resolveTargetItem(source, request, calibratedItems);

            if (target !== undefined)
                for (const calibrated of calibratedItems)
                    if (!sameItemIdentity(calibrated.item, target))
                        throw new POIError(`${calibrated.text} is for the ${calibrated.item.text}, not for the ${target.text}!`, {
                            code: 'QI_TARGET_MISMATCH',
                        });
            return target;
        },
        target => (target === undefined ? { result: 'not-applicable' } : { counted: calibratedItems.length }),
    );

    if (targetItem !== undefined) {
        for (const cert of certificates) cert.cover(targetItem);

        for (const decl of declarations) decl.model.cover(targetItem);
    }

    const complianceLevel = assessConformity(certificates, declarations, calibratedItems, targetItem, policy);

    return {
        roamingNetworkId: networkIdOf(source),
        trustSource,
        at,
        ...(validUntil !== undefined ? { validUntil } : {}),
        ...(targetItem !== undefined ? { targetItem } : {}),
        complianceLevel,
        certificatesOfConformity: certificates,
        declarationsOfConformity: declarations,
        calibrationCertificates: calibrations,
        ptbCalibrationCertificates: ptbCalibrations,
        documents: entries,
    };
}
