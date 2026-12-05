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

import { timeOf, toTimestamp } from '../common.ts';
import { POIError } from '../errors.ts';
import { parseJSON } from '../json/parse.ts';
import { get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import type { POIPublicKey } from '../keys.ts';
import { RoamingNetwork } from '../network/roamingNetwork.ts';
import type { ChargingStationProof } from '../proofs/stationProof.ts';
import { TrustAnchor } from '../proofs/trustAnchor.ts';
import { TrustContext } from '../proofs/trustContext.ts';
import { DigitalCalibrationCertificate } from '../qidigital/calibrationCertificate.ts';
import { approvesQualitySystem, DigitalCertificateOfConformity } from '../qidigital/certificateOfConformity.ts';
import { DigitalDeclarationOfConformity } from '../qidigital/declarationOfConformity.ts';
import { idOf, sameId } from '../qidigital/json.ts';
import {
    bodyOf, chargingStationIdOf, effectiveChargingStationOf, effectiveEnergyMeterOf, entityId, manufacturerOf,
    networkIdOf, sameChargingStation, type QIDigitalNetworkSource,
} from '../qidigital/network.ts';
import { QIDigitalItem } from '../qidigital/parts.ts';
import { verifyChargingStation, type VerifiedChargingStation } from './chargingStation.ts';
import type { MeasurementKeySource } from './measurementKeys.ts';


export type QIDigitalDocumentKind =
    | 'certificateOfConformity'
    | 'declarationOfConformity'
    | 'calibrationCertificate';

export type QIDigitalTrustSource =
    | 'roaming-network'
    | 'station-proof';

export type QIDigitalComplianceLevel =
    | 'full-metrological-chain'
    | 'conformity-assessed'
    | 'calibrated'
    | 'partial';

export type ParsedQIDigitalDocument =
    | { readonly kind: 'certificateOfConformity'; readonly document: DigitalCertificateOfConformity }
    | { readonly kind: 'declarationOfConformity'; readonly document: DigitalDeclarationOfConformity }
    | { readonly kind: 'calibrationCertificate';  readonly document: DigitalCalibrationCertificate };

export interface VerifiedQIDigitalDocumentEntry {
    readonly kind:        QIDigitalDocumentKind;
    readonly id:          string;
    readonly digest:      string;
    readonly issuerId:    string;
    readonly keyId:       string;
    readonly algorithm:   string;
    readonly signedAt:    number;
    readonly validUntil?: number;
}

export interface QIDigitalBundlePolicy {
    readonly requireTypeExamination?:                 boolean;
    readonly requireQualitySystemApproval?:           boolean;
    readonly requireDeclarationOfConformity?:         boolean;
    readonly requireCalibrationCertificate?:          boolean;
    /** Default: true — every certificateId named by a declaration must be present in the bundle. */
    readonly requireCompleteDeclarationCertificates?: boolean;
    /** Default: true — every calibration certificate must pass all stated measurement conformity checks. */
    readonly requirePassingCalibration?:              boolean;
    /** Default: true — every calibration certificate must not be due for recalibration at evaluation time. */
    readonly requireNotDueForRecalibration?:          boolean;
    /** Caller-authorized signing key compromises, never read from the documents themselves. */
    readonly revocations?: readonly { readonly keyId: string; readonly invalidFrom: number }[];
}

export interface VerifyQIDigitalBundleBaseRequest {
    readonly documents:                  readonly (JSONValue | string)[];
    readonly at?:                        number | Date | string;
    readonly chargingStationOperatorId?: string;
    readonly chargingStationId?:         string;
    readonly evseId?:                    string;
    readonly meterSource?:               MeasurementKeySource;
    readonly meterId?:                   string;
    readonly policy?:                    QIDigitalBundlePolicy;
}

export type VerifyQIDigitalBundleRequest =
    | (VerifyQIDigitalBundleBaseRequest & {
          readonly network: RoamingNetwork;
      })
    | (VerifyQIDigitalBundleBaseRequest & {
          readonly station: VerifiedChargingStation;
      })
    | (VerifyQIDigitalBundleBaseRequest & {
          readonly trust:        TrustAnchor | TrustContext | JSONValue;
          readonly stationProof: ChargingStationProof | JSONValue;
      });

export interface VerifiedQIDigitalBundle {
    readonly roamingNetworkId:         string;
    readonly trustSource:              QIDigitalTrustSource;
    readonly at:                       number;
    readonly validUntil?:              number;
    readonly targetItem?:              QIDigitalItem;
    readonly complianceLevel:          QIDigitalComplianceLevel;
    readonly certificatesOfConformity: readonly DigitalCertificateOfConformity[];
    readonly declarationsOfConformity: readonly DigitalDeclarationOfConformity[];
    readonly calibrationCertificates:  readonly DigitalCalibrationCertificate[];
    readonly documents:                readonly VerifiedQIDigitalDocumentEntry[];
}


function toJSONObject(input: JSONValue | string): JSONObject {

    const parsed = typeof input === 'string' ? parseJSON(input) : input;

    if (!isObject(parsed))
        throw new POIError('A QI-Digital document must be a JSON object!');

    return parsed;

}


/**
 * Extracts the sorted distinct `ConformityAssessmentBody` identifications referenced across the given QI-Digital JSON
 * documents, for requesting `?conformityAssessmentBodyIds=` on charging station proofs (SPECIFICATION.md 8.4 & 14.10).
 */
export function qiDigitalBodyIds(documents: readonly (JSONValue | string)[]): string[] {

    const byLower = new Map<string, string>();

    const add = (candidate: JSONValue | undefined): void => {
        if (typeof candidate !== 'string')
            return;
        const normalized = idOf(candidate);
        if (normalized === undefined)
            return;
        const key = normalized.toLowerCase();
        if (!byLower.has(key))
            byLower.set(key, normalized);
    };

    for (const raw of documents) {

        const json = toJSONObject(raw);

        add(get(json, 'conformityAssessmentBodyId'));
        add(get(json, 'calibrationLaboratoryId'));

        const notifiedBodies = get(json, 'notifiedBodies');
        if (isArray(notifiedBodies))
            for (const entry of notifiedBodies)
                if (isObject(entry))
                    add(get(entry, 'conformityAssessmentBodyId'));

    }

    return [ ...byLower.values() ].sort((left, right) => left < right ? -1 : left > right ? 1 : 0);

}


/**
 * Parses one QI-Digital JSON document polymorphically by its `@context` (SPECIFICATION.md 14.10).
 */
export function parseQIDigitalDocument(value: JSONValue | string): ParsedQIDigitalDocument {

    const json    = toJSONObject(value);
    const context = get(json, '@context');
    const text    = typeof context === 'string' ? context : '';

    if (text === DigitalCertificateOfConformity.CONTEXT)
        return { kind: 'certificateOfConformity', document: DigitalCertificateOfConformity.parse(json) };

    if (text === DigitalDeclarationOfConformity.CONTEXT)
        return { kind: 'declarationOfConformity', document: DigitalDeclarationOfConformity.parse(json) };

    if (text === DigitalCalibrationCertificate.CONTEXT)
        return { kind: 'calibrationCertificate', document: DigitalCalibrationCertificate.parse(json) };

    throw new POIError(`Unknown or missing QI-Digital JSON-LD context '${text}'!`);

}


function minTime(left: number | undefined, right: number | undefined): number | undefined {
    if (left !== undefined && right !== undefined)
        return Math.min(left, right);
    return left ?? right;
}

function isKeyRevoked(revocations: readonly { readonly keyId: string; readonly invalidFrom: number }[] | undefined,
                      keyId: string,
                      signedAt: number,
                      at: number): boolean {

    if (revocations === undefined)
        return false;

    const cutoff = Math.max(signedAt, at);
    return revocations.some(entry => entry.keyId === keyId && entry.invalidFrom <= cutoff);

}

function findBodySigningKey(source: QIDigitalNetworkSource, bodyId: string, keyId: string): POIPublicKey | undefined {
    return bodyOf(source, bodyId)?.signingKeys.find(key => key.id === keyId);
}

function findManufacturerSigningKey(source: QIDigitalNetworkSource, isStation: boolean, manufacturerId: string, keyId: string): POIPublicKey | undefined {
    return manufacturerOf(source, isStation ? 'chargingStation' : 'energyMeter', manufacturerId)?.signingKeys.find(key => key.id === keyId);
}

function sameItemIdentity(left: QIDigitalItem, right: QIDigitalItem): boolean {

    if (left.type !== right.type)
        return false;

    if (left.type === 'ChargingStation') {
        const leftCs  = chargingStationIdOf(left.id);
        const rightCs = chargingStationIdOf(right.id);
        return leftCs !== undefined && rightCs !== undefined && sameChargingStation(leftCs, rightCs);
    }

    return sameId(left.id, right.id);

}

function resolveCanonicalItem(source: QIDigitalNetworkSource, item: QIDigitalItem): QIDigitalItem {

    if (item.type === 'ChargingStation') {
        const parsed  = chargingStationIdOf(item.id);
        const station = parsed === undefined ? undefined : effectiveChargingStationOf(source, parsed);
        return station === undefined ? item : QIDigitalItem.ofChargingStation(station);
    }

    const meter = effectiveEnergyMeterOf(source, item.id);
    return meter === undefined ? item : QIDigitalItem.ofEnergyMeter(meter);

}

const objectsOf = (value: JSONValue | undefined): JSONObject[] =>
    isArray(value) ? value.filter(isObject) : [];

function resolveTargetItem(source: QIDigitalNetworkSource,
                           request: VerifyQIDigitalBundleBaseRequest,
                           calibrations: readonly DigitalCalibrationCertificate[]): QIDigitalItem | undefined {

    const hasSelector = request.chargingStationId !== undefined ||
                        request.evseId            !== undefined ||
                        request.meterSource       !== undefined ||
                        request.meterId           !== undefined;

    if (!hasSelector) {

        const [ first ] = calibrations;
        if (first === undefined)
            return undefined;

        for (let i = 1; i < calibrations.length; i++) {
            const current = calibrations[i];
            if (current !== undefined && !sameItemIdentity(first.item, current.item))
                throw new POIError('All calibration certificates in a bundle must refer to the same equipment item!');
        }

        return resolveCanonicalItem(source, first.item);

    }

    const meterSource: MeasurementKeySource =
        request.meterSource ??
        (request.evseId !== undefined
             ? 'evse-meter'
             : request.meterId !== undefined
                   ? 'station-meter'
                   : 'charging-station');

    const evseIdText    = request.evseId?.trim();
    const stationIdText = request.chargingStationId?.trim();
    const meterIdText   = request.meterId?.trim();

    if (meterSource === 'evse-meter' && (evseIdText === undefined || evseIdText.length === 0))
        throw new POIError('Selecting an EVSE meter requires an EVSEId!');

    if (meterSource === 'charging-station' && meterIdText !== undefined && meterIdText.length > 0)
        throw new POIError("meterId cannot be combined with meterSource 'charging-station'!");

    let stationJSON: JSONObject | undefined;
    let evseJSON:    JSONObject | undefined;

    if (source instanceof RoamingNetwork) {

        const operators = objectsOf(get(source.effectiveContent, 'chargingStationOperators'));

        if (evseIdText !== undefined && evseIdText.length > 0) {
            for (const operator of operators) {
                if (request.chargingStationOperatorId !== undefined && !sameId(entityId(operator), request.chargingStationOperatorId))
                    continue;
                for (const pool of objectsOf(get(operator, 'chargingPools')))
                    for (const cs of objectsOf(get(pool, 'chargingStations'))) {
                        const foundEvse = objectsOf(get(cs, 'EVSEs')).find(candidate => sameId(entityId(candidate), evseIdText));
                        if (foundEvse !== undefined) {
                            stationJSON = cs;
                            evseJSON    = foundEvse;
                            break;
                        }
                    }
                if (evseJSON !== undefined)
                    break;
            }

            if (stationJSON === undefined || evseJSON === undefined)
                throw new POIError(`The EVSE '${evseIdText}' is unknown in the roaming network '${source.id}'!`);

            if (stationIdText !== undefined && stationIdText.length > 0) {
                const reqCs = chargingStationIdOf(stationIdText);
                const actCs = chargingStationIdOf(entityId(stationJSON));
                if (reqCs === undefined || actCs === undefined || !sameChargingStation(reqCs, actCs))
                    throw new POIError(`The EVSE '${evseIdText}' belongs to charging station '${entityId(stationJSON)}', not '${stationIdText}'!`);
            }
        }
        else if (stationIdText !== undefined && stationIdText.length > 0) {
            const parsedCs = chargingStationIdOf(stationIdText);
            if (parsedCs === undefined)
                throw new POIError(`Invalid charging station identification '${stationIdText}'!`);
            stationJSON = effectiveChargingStationOf(source, parsedCs);
            if (stationJSON === undefined)
                throw new POIError(`The charging station '${stationIdText}' is unknown in the roaming network '${source.id}'!`);
        }
        else {
            throw new POIError('Selecting a target equipment item requires an EVSEId or a ChargingStationId!');
        }

    }
    else {

        stationJSON = source.chargingStation;
        const actualCsText = entityId(stationJSON);

        if (stationIdText !== undefined && stationIdText.length > 0) {
            const reqCs = chargingStationIdOf(stationIdText);
            const actCs = chargingStationIdOf(actualCsText);
            if (reqCs === undefined || actCs === undefined || !sameChargingStation(reqCs, actCs))
                throw new POIError(`The verified station proof is for '${actualCsText}', not '${stationIdText}'!`);
        }

        if (evseIdText !== undefined && evseIdText.length > 0) {
            evseJSON = source.evses.find(candidate => sameId(entityId(candidate), evseIdText));
            if (evseJSON === undefined)
                throw new POIError(`The EVSE '${evseIdText}' is unknown at the charging station '${actualCsText}'!`);
        }

    }

    const resolvedStationText = entityId(stationJSON);

    if (meterSource === 'evse-meter') {
        const resolvedEvse = evseJSON;
        if (resolvedEvse === undefined)
            throw new POIError('Selecting an EVSE meter requires an EVSEId!');
        const evseMeter = get(resolvedEvse, 'energyMeter');
        if (!isObject(evseMeter))
            throw new POIError(`The EVSE '${entityId(resolvedEvse)}' has no embedded energy meter!`);
        if (meterIdText !== undefined && meterIdText.length > 0 && !sameId(entityId(evseMeter), meterIdText))
            throw new POIError(`The energy meter '${entityId(evseMeter)}' of the EVSE '${entityId(resolvedEvse)}' does not match the requested meter '${meterIdText}'!`);
        return QIDigitalItem.ofEnergyMeter(evseMeter);
    }

    if (meterSource === 'station-meter') {
        const stationMeters = objectsOf(get(stationJSON, 'energyMeters'));
        if (stationMeters.length === 0)
            throw new POIError(`The charging station '${resolvedStationText}' has no station-level energy meters!`);
        if (meterIdText !== undefined && meterIdText.length > 0) {
            const selected = stationMeters.find(candidate => sameId(entityId(candidate), meterIdText));
            if (selected === undefined)
                throw new POIError(`The charging station '${resolvedStationText}' has no station-level energy meter '${meterIdText}'!`);
            return QIDigitalItem.ofEnergyMeter(selected);
        }
        const [ single ] = stationMeters;
        if (single === undefined || stationMeters.length > 1)
            throw new POIError(`The charging station '${resolvedStationText}' has multiple station-level energy meters; specify meterId!`);
        return QIDigitalItem.ofEnergyMeter(single);
    }

    return QIDigitalItem.ofChargingStation(stationJSON);

}


/**
 * Verifies a bundle of QI-Digital metrological documents (`D-CoC`, `DDoC`, `DCC`) against a `RoamingNetwork`, an
 * already-verified `VerifiedChargingStation`, or a `(TrustAnchor | TrustContext, ChargingStationProof)` pair
 * (SPECIFICATION.md section 14.10; concepts/QIDigital.md).
 */
export function verifyQIDigitalBundle(request: VerifyQIDigitalBundleRequest): VerifiedQIDigitalBundle {

    if (request.documents.length === 0)
        throw new POIError('A QI-Digital bundle requires at least one document!');

    let source:      QIDigitalNetworkSource;
    let trustSource: QIDigitalTrustSource;
    let at:          number;
    let validUntil:  number | undefined;

    if ('network' in request) {
        source      = request.network;
        trustSource = 'roaming-network';
        at          = timeOf(request.at);
        validUntil  = undefined;
    }
    else if ('station' in request) {
        source      = request.station;
        trustSource = 'station-proof';
        at          = request.at === undefined ? request.station.verification.at : timeOf(request.at);
        validUntil  = request.station.verification.validUntil;
    }
    else {
        const authority = typeof request.trust === 'string'
                              ? TrustAnchor.parse(request.trust)
                              : request.trust instanceof TrustAnchor || request.trust instanceof TrustContext
                                    ? request.trust
                                    : TrustAnchor.fromJSON(request.trust);
        const evalAt    = authority instanceof TrustContext
                              ? (request.at === undefined ? authority.evaluatedAt : timeOf(request.at))
                              : timeOf(request.at);
        const station   = verifyChargingStation(authority, request.stationProof, {
            at: evalAt,
            ...(request.chargingStationId !== undefined ? { chargingStationId: request.chargingStationId } : {}),
            ...(request.evseId            !== undefined ? { evseId:            request.evseId }            : {}),
        });
        source      = station;
        trustSource = 'station-proof';
        at          = evalAt;
        validUntil  = station.verification.validUntil;
    }

    const policy                                 = request.policy;
    const requireCompleteDeclarationCertificates = policy?.requireCompleteDeclarationCertificates ?? true;
    const requirePassingCalibration              = policy?.requirePassingCalibration              ?? true;
    const requireNotDueForRecalibration          = policy?.requireNotDueForRecalibration          ?? true;

    const seenIds       = new Set<string>();
    const certificates: DigitalCertificateOfConformity[] = [];
    const declarations: DigitalDeclarationOfConformity[] = [];
    const calibrations: DigitalCalibrationCertificate[]  = [];
    const entries:      VerifiedQIDigitalDocumentEntry[] = [];

    for (const raw of request.documents) {

        const parsed = parseQIDigitalDocument(raw);

        if (parsed.kind === 'certificateOfConformity') {

            const cert      = parsed.document;
            const uniqueKey = `${parsed.kind}:${cert.id.toLowerCase()}`;
            if (seenIds.has(uniqueKey))
                throw new POIError(`Duplicate QI-Digital certificate of conformity '${cert.id}' in bundle!`);
            seenIds.add(uniqueKey);

            cert.verify(source, at);

            const signature = cert.signature;
            if (signature === undefined)
                throw new POIError(`${cert.documentText} is not signed!`);

            if (isKeyRevoked(policy?.revocations, signature.keyId, signature.signedAt, at))
                throw new POIError(`The signing key '${signature.keyId}' of ${cert.issuerText} has been revoked!`);

            const signingKey    = findBodySigningKey(source, cert.conformityAssessmentBodyId, signature.keyId);
            const docValidUntil = minTime(cert.validUntil, signingKey?.notAfter);
            validUntil          = minTime(validUntil, docValidUntil);

            certificates.push(cert);
            entries.push({
                kind:       parsed.kind,
                id:         cert.id,
                digest:     cert.digest,
                issuerId:   cert.conformityAssessmentBodyId,
                keyId:      signature.keyId,
                algorithm:  signature.algorithm,
                signedAt:   signature.signedAt,
                ...(docValidUntil !== undefined ? { validUntil: docValidUntil } : {}),
            });

        }
        else if (parsed.kind === 'declarationOfConformity') {

            const decl      = parsed.document;
            const uniqueKey = `${parsed.kind}:${decl.id.toLowerCase()}`;
            if (seenIds.has(uniqueKey))
                throw new POIError(`Duplicate QI-Digital declaration of conformity '${decl.id}' in bundle!`);
            seenIds.add(uniqueKey);

            decl.verify(source, at);

            const signature = decl.signature;
            if (signature === undefined)
                throw new POIError(`${decl.documentText} is not signed!`);

            if (isKeyRevoked(policy?.revocations, signature.keyId, signature.signedAt, at))
                throw new POIError(`The signing key '${signature.keyId}' of ${decl.issuerText} has been revoked!`);

            const signingKey    = findManufacturerSigningKey(source, decl.model.type === 'ChargingStationModel', decl.model.manufacturerId, signature.keyId);
            const docValidUntil = signingKey?.notAfter;
            validUntil          = minTime(validUntil, docValidUntil);

            declarations.push(decl);
            entries.push({
                kind:       parsed.kind,
                id:         decl.id,
                digest:     decl.digest,
                issuerId:   decl.model.manufacturerId,
                keyId:      signature.keyId,
                algorithm:  signature.algorithm,
                signedAt:   signature.signedAt,
                ...(docValidUntil !== undefined ? { validUntil: docValidUntil } : {}),
            });

        }
        else {

            const cal       = parsed.document;
            const uniqueKey = `${parsed.kind}:${cal.id.toLowerCase()}`;
            if (seenIds.has(uniqueKey))
                throw new POIError(`Duplicate QI-Digital calibration certificate '${cal.id}' in bundle!`);
            seenIds.add(uniqueKey);

            cal.verify(source, at);

            const signature = cal.signature;
            if (signature === undefined)
                throw new POIError(`${cal.documentText} is not signed!`);

            if (isKeyRevoked(policy?.revocations, signature.keyId, signature.signedAt, at))
                throw new POIError(`The signing key '${signature.keyId}' of ${cal.issuerText} has been revoked!`);

            if (requirePassingCalibration && !cal.passes)
                throw new POIError(`The digital calibration certificate '${cal.id}' does not pass all stated measurement conformity checks!`);

            if (requireNotDueForRecalibration && cal.isDueAt(at))
                throw new POIError(`The digital calibration certificate '${cal.id}' is due for recalibration at ${toTimestamp(at)}!`);

            const signingKey    = findBodySigningKey(source, cal.calibrationLaboratoryId, signature.keyId);
            const docValidUntil = minTime(requireNotDueForRecalibration ? cal.recalibrationDue : undefined, signingKey?.notAfter);
            validUntil          = minTime(validUntil, docValidUntil);

            calibrations.push(cal);
            entries.push({
                kind:       parsed.kind,
                id:         cal.id,
                digest:     cal.digest,
                issuerId:   cal.calibrationLaboratoryId,
                keyId:      signature.keyId,
                algorithm:  signature.algorithm,
                signedAt:   signature.signedAt,
                ...(docValidUntil !== undefined ? { validUntil: docValidUntil } : {}),
            });

        }

    }

    // Cross-check every declaration against its referenced certificates of conformity.
    for (const decl of declarations)
        for (const nb of decl.notifiedBodies) {

            if (nb.certificateId === undefined)
                continue;

            const matchedCert = certificates.find(cert => sameId(cert.id, nb.certificateId));
            if (matchedCert === undefined) {
                if (requireCompleteDeclarationCertificates)
                    throw new POIError(`The certificate of conformity '${nb.certificateId}' named by ${decl.documentText} is missing from the bundle!`);
                continue;
            }

            decl.verifyCertificate(matchedCert);

        }

    const targetItem = resolveTargetItem(source, request, calibrations);

    if (targetItem !== undefined) {

        for (const cal of calibrations)
            if (!sameItemIdentity(cal.item, targetItem))
                throw new POIError(`The digital calibration certificate '${cal.id}' is for the ${cal.item.text}, not for the ${targetItem.text}!`);

        for (const cert of certificates)
            cert.cover(targetItem);

        for (const decl of declarations)
            decl.model.cover(targetItem);

    }

    const hasModelDCoC         = certificates.some(cert => cert.model !== undefined);
    const hasStandaloneModel   = certificates.some(cert => cert.module === 'F' || cert.module === 'F1' || cert.module === 'G');
    const hasQualitySystemDCoC = certificates.some(cert => approvesQualitySystem(cert.module));
    const hasDDoC              = declarations.length > 0;
    const hasDCC               = calibrations.length > 0;

    if (policy?.requireTypeExamination === true && !hasModelDCoC)
        throw new POIError('Policy requires a model type-examination or product-verification certificate of conformity (module B, F, F1 or G)!');

    if (policy?.requireQualitySystemApproval === true && !hasQualitySystemDCoC)
        throw new POIError('Policy requires a manufacturer quality-system certificate of conformity (module D, D1, E, E1, H or H1)!');

    if (policy?.requireDeclarationOfConformity === true && !hasDDoC)
        throw new POIError('Policy requires a digital EU declaration of conformity!');

    if (policy?.requireCalibrationCertificate === true && !hasDCC)
        throw new POIError('Policy requires a digital calibration certificate!');

    const fullConformity  = hasDDoC && hasModelDCoC && (hasQualitySystemDCoC || hasStandaloneModel);
    const complianceLevel: QIDigitalComplianceLevel =
        targetItem !== undefined && hasDCC && fullConformity && calibrations.every(cal => cal.passes && !cal.isDueAt(at))
            ? 'full-metrological-chain'
            : hasDDoC && (hasModelDCoC || hasQualitySystemDCoC)
                  ? 'conformity-assessed'
                  : hasDCC
                        ? 'calibrated'
                        : 'partial';

    return {
        roamingNetworkId:         networkIdOf(source),
        trustSource,
        at,
        ...(validUntil !== undefined ? { validUntil } : {}),
        ...(targetItem !== undefined ? { targetItem } : {}),
        complianceLevel,
        certificatesOfConformity: certificates,
        declarationsOfConformity: declarations,
        calibrationCertificates:  calibrations,
        documents:                entries,
    };

}
