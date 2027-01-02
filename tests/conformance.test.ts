import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import {
    applies,
    canonical,
    chargyDocument,
    deviates,
    discovery,
    encodings,
    evTaler,
    histories,
    history,
    historyDocument,
    lifecycle,
    patched,
    qiDigital,
    qiDigitalDocument,
    qiDigitalText,
    refusals,
    runDocument,
    runText,
    specification,
    status,
    tariffs,
    trust,
    verifier,
    type AnchoredSnapshotCase,
    type HeadSelectionCase,
    type DiscoveryReviewCase,
    type DiscoveryTrustListCase,
    type DocumentRef,
    type DocumentStep,
    type EVTalerRatesGiven,
    type EVTalerVector,
    type HistoryReplayVector,
    type LifecycleAbsenceCase,
    type LifecycleArchiveCase,
    type LifecycleChainCase,
    type LifecycleEvidenceCase,
    type LifecycleRecoveryCase,
    type LifecycleTrustedArchiveCase,
    type LifetimeText,
    type RevocationText,
    type WitnessText,
    type QIDigitalBundleCase,
    type QIDigitalBundlePolicyCase,
    type QIDigitalCase,
    type QIDigitalVector,
    type RefusalVector,
    type ReplayStep,
    type StatusAvailabilityCase,
    type StatusPointInTimeCase,
    type StatusStatementCase,
    type TrustCase,
    type VerifierCase,
    type VerifierPolicy,
    type KeyStatementChainOutcome,
    type VerifierVector,
} from './conformance.ts';

import { parseJSON, parseJSONBytes, parseJSONObject } from '../src/json/parse.ts';
import { canonicalJSON, canonicalJSONBytes, ordinal } from '../src/json/canonical.ts';
import { toTimestamp } from '../src/common.ts';
import { asText, isArray, isObject, type JSONObject, type JSONValue } from '../src/json/value.ts';
import { deterministicCbor } from '../src/encoding/cbor.ts';
import { fromBase45, fromBase64, fromHex, toBase45, toHex } from '../src/encoding/text.ts';
import { hash, type HashAlgorithm } from '../src/crypto/hash.ts';
import { verifySignature } from '../src/crypto/signature.ts';
import { POIPublicKey } from '../src/keys.ts';
import { POIError, required } from '../src/errors.ts';
import { etagToText, type ETag, type ETagFormat } from '../src/etags.ts';
import { RoamingNetwork, RoamingNetworkOperator } from '../src/network/roamingNetwork.ts';
import { effectiveChargingStationOperator } from '../src/network/effective.ts';
import { Commit } from '../src/history/commit.ts';
import { Checkpoint, CheckpointProof } from '../src/history/checkpoint.ts';
import { History, type SnapshotOptions } from '../src/history/history.ts';
import { PriceStatement, parsePriceStatements, verifyCheckpointPriceStatements } from '../src/proofs/priceStatement.ts';
import { TrustAnchor } from '../src/proofs/trustAnchor.ts';
import { ChargingStationProof } from '../src/proofs/stationProof.ts';
import { verifyChargingStation, verifyPriceStatements, verifyStatusStatements } from '../src/verifier/chargingStation.ts';
import { StatusStatement } from '../src/proofs/statusStatement.ts';
import { verifyStatusAvailability, type StatusAvailabilityPolicy } from '../src/verifier/statusAvailability.ts';
import { DigitalCalibrationCertificate } from '../src/qidigital/calibrationCertificate.ts';
import { DigitalCertificateOfConformity } from '../src/qidigital/certificateOfConformity.ts';
import { DigitalDeclarationOfConformity } from '../src/qidigital/declarationOfConformity.ts';
import { QIDigitalItem } from '../src/qidigital/parts.ts';
import { Decimal } from '../src/json/decimal.ts';
import { EVTalerRates, NetDecimal, writeAmount, writeDecimal } from '../src/evTaler/amounts.ts';
import { EVTalerContractTerms, type EVTalerVerifiedStep } from '../src/evTaler/contractTerms.ts';
import {
    EVTalerSignedMeterValue,
    verifyMeterValue,
    type EVTalerMeasurementKey,
    type EVTalerMeterReading,
} from '../src/evTaler/meterValue.ts';
import { EVTalerPayURI } from '../src/evTaler/payURI.ts';
import { EVTalerSettlement } from '../src/evTaler/settlement.ts';
import { EVTalerCovers, EVTalerStep } from '../src/evTaler/step.ts';
import type { EVTalerMerchant } from '../src/network/evTaler.ts';
import type { VerifiedChargingStation } from '../src/verifier/chargingStation.ts';
import {
    applyTrustListSelection,
    calculateChargingSessionCostFromJSON,
    CustomerConsentReceipt,
    historicalOperatorContext,
    HistoricalTrustContext,
    initialTrustEpoch,
    isHashAlgorithm,
    KeyStatement,
    parseCustomerConsentPolicy,
    parseTrustedWitnesses,
    parseWitnessPublicationPolicy,
    pricePublicationOfferHashes,
    PricePublicationReceipt,
    qiDigitalBodyIds,
    qiDigitalLaboratoryIds,
    PTBCalibrationCertificate,
    redactArchiveSegment,
    reviewTrustList,
    selectCanonicalHead,
    type HeadSelectionResult,
    TrustContext,
    TrustList,
    TrustListCuratorAnchor,
    TrustTransition,
    trustPolicyId,
    trustStatementDigest,
    verifyAbsenceProof,
    verifyAbsenceProofAgainstETag,
    verifyArchiveSegment,
    verifyChargingDocumentKeys,
    verifyChargingTariffOffers,
    verifyCheckpointEvidenceChain,
    verifyCheckpointEvidenceRecord,
    verifyTrustedArchiveSegment,
    type AlgorithmLifetime,
    type ArchiveVerificationCoverage,
    type EvidenceChainPolicy,
    type EvidenceSignatureDecision,
    verifyCustomerConsentReceipt,
    verifyEpochRecovery,
    verifyHistoricalMeterEvidence,
    verifyMeterKey,
    verifyQIDigitalBundle,
    assessSessionPriceEvidence,
    verifyTrustList,
    VerifiedTrustTransition,
    type ChargingSessionCost,
    type CustomerConsentPolicy,
    type HistoricalMeterPolicy,
    type QIDigitalBundlePolicy,
    type VerifiedChargingTariffOffers,
    type VerifiedQIDigitalBundle,
    type VerifiedTrustList,
    type WitnessPublicationPolicy,
} from '../src/index.ts';

// The golden vectors of WWCPPOIConformanceTests (tests/conformance.ts says where they come from): what this library and
// the C# implementation both must calculate, take and refuse.

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

describe('Golden vectors: canonical JSON, deterministic CBOR and encodings', () => {
    for (const vector of canonical.vectors.filter(applies))
        it(`${vector.id}: ${vector.description}`, () => {
            // A known deviation pinned: what this library gives differs from the vector, or it refuses the input. Once it
            // holds, the marker goes in WWCPPOIConformanceTests.
            if (deviates(vector)) {
                let holds: boolean;

                try {
                    const value = parseJSON(vector.input);
                    holds =
                        canonicalJSON(value) === vector.expected.canonical &&
                        (vector.expected.cborHex === undefined || toHex(deterministicCbor(value)) === vector.expected.cborHex);
                } catch {
                    holds = false;
                }

                expect(holds).toBe(false);
                return;
            }

            const value = parseJSON(vector.input);
            expect(canonicalJSON(value)).toBe(vector.expected.canonical);
            if (vector.expected.cborHex !== undefined) expect(toHex(deterministicCbor(value))).toBe(vector.expected.cborHex);
        });

    for (const vector of canonical.invalidInputs.filter(applies))
        it(`${vector.id} (${vector.expectedError}): ${vector.description}`, () => {
            if (deviates(vector)) expect(() => parseJSON(vector.input)).not.toThrow();
            else expect(() => parseJSON(vector.input)).toThrow(vector.reason);
        });

    for (const vector of canonical.invalidUTF8Inputs.filter(applies))
        it(`${vector.id} (${vector.expectedError}): ${vector.description}`, () => {
            // Read as bytes, as a body is read: refused, before any JSON is read of them (RFC 8259, 8.1).
            const bytes = fromHex(vector.inputHex, true);
            if (deviates(vector)) expect(() => parseJSONBytes(bytes)).not.toThrow();
            else expect(() => parseJSONBytes(bytes)).toThrow(vector.reason);
        });

    for (const vector of encodings.base64)
        it(`${vector.id}: ${vector.description}`, () => {
            expect(toHex(fromBase64(vector.text))).toBe(vector.hex);
        });

    for (const vector of encodings.base64Invalid)
        it(`${vector.id}: ${vector.description}`, () => {
            expect(() => fromBase64(vector.text)).toThrow();
        });

    for (const vector of encodings.base45)
        it(`${vector.id}: ${vector.description}`, () => {
            expect(toHex(fromBase45(vector.text))).toBe(vector.hex);
            expect(toBase45(fromHex(vector.hex))).toBe(vector.text);
        });

    for (const vector of encodings.base45Invalid)
        it(`${vector.id}: ${vector.description}`, () => {
            expect(() => fromBase45(vector.text)).toThrow();
        });
});

describe('Golden vectors: the examples of SPECIFICATION.md, section 6', () => {
    const keyOf = (vector: { coseKey: string; keyId: string }): POIPublicKey =>
        POIPublicKey.parse({ '@id': vector.keyId, key: vector.coseKey });

    for (const vector of specification.contents)
        it(`${vector.id}: ${vector.description}`, () => {
            const content = parseJSONObject(vector.content);
            expect(canonicalJSON(content)).toBe(vector.content);
            expect(RoamingNetwork.parse(content).eTags().map(etagToText)).toEqual(vector.eTags);
        });

    for (const vector of specification.skeletons)
        it(`${vector.id}: ${vector.description}`, () => {
            const skeleton = parseJSONObject(vector.skeleton);
            expect(canonicalJSON(skeleton)).toBe(vector.skeleton);
            expect(toHex(hash(vector.hashAlgorithm as HashAlgorithm, Uint8Array.of(0x00, ...canonicalJSONBytes(skeleton))))).toBe(
                vector.digest,
            );
        });

    for (const vector of specification.commits)
        it(`${vector.id}: ${vector.description}`, () => {
            const commit = Commit.parse(parseJSON(JSON.stringify(vector.commit)));
            expect(commit.id).toBe(vector.commitId);
            expect(commit.identificationHash).toBe(vector.hashAlgorithm);
            expect(canonicalJSON(commit.identificationContent())).toBe(vector.content);
        });

    for (const vector of specification.keys)
        it(`${vector.id}: ${vector.description}`, () => {
            expect(keyOf(vector).id).toBe(vector.keyId);
            expect(() => POIPublicKey.parse({ '@id': '0'.repeat(64), key: vector.coseKey })).toThrow();
        });

    for (const vector of specification.signatures)
        it(`${vector.id}: ${vector.description}`, () => {
            expect(canonicalJSON(parseJSONObject(vector.input))).toBe(vector.input);
            verifySignature(vector.algorithm, keyOf(vector).key, utf8(vector.input), vector.value);
        });

    for (const vector of specification.invalidSignatures)
        it(`${vector.id}: ${vector.description}`, () => {
            expect(() => {
                verifySignature(vector.algorithm, keyOf(vector).key, utf8(vector.input), vector.value);
            }).toThrow();
        });

    for (const vector of specification.priceStatements)
        it(`${vector.id}: ${vector.description}`, () => {
            expect(PriceStatement.parse(parseJSON(vector.statement)).digestHex()).toBe(vector.digest);
        });

    for (const vector of specification.trustAnchors)
        it(`${vector.id}: ${vector.description}`, () => {
            const anchor = TrustAnchor.parse(vector.qrCode);
            expect([anchor.id, anchor.urls, anchor.keys, anchor.minConsensus]).toEqual([
                vector.roamingNetworkId,
                vector.urls,
                vector.keys,
                vector.minConsensus,
            ]);
            expect(canonicalJSON(anchor.toJSON())).toBe(canonicalJSON(parseJSON(vector.json)));
            expect(anchor.toQRCode()).toBe(vector.qrCode);
            expect(TrustAnchor.fromJSON(parseJSON(vector.json)).toQRCode()).toBe(vector.qrCode);
        });
});

describe('Golden vectors: station proofs of the example network against a trust anchor (8.4 to 8.6)', () => {
    for (const vector of trust.stationProofs.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const proof = parseJSONObject(vector.proof);
            const anchor = TrustAnchor.fromJSON(parseJSON(vector.trustAnchor));
            const verify = (): unknown => verifyChargingStation(anchor, proof, { at: vector.at, evseId: vector.evseId });

            // The root the proof leads to, whatever its attestations: also a proof refused for one of them, as one without
            // a validUntil, leads to it.
            expect(etagToText(ChargingStationProof.parse({ ...proof, attestations: [] }).calculate().eTag)).toBe(vector.root);

            if ((vector.expected === 'accepted') !== deviates(vector)) verify();
            else if (vector.reason === undefined) expect(verify).toThrow();
            else expect(verify).toThrow(vector.reason);
        });
});

describe('Golden vectors: charging tariff offer proofs against a trust anchor (8.4 and 14.7)', () => {
    const idsOf = (items: readonly JSONObject[]): string[] => items.map(item => asText(item['@id']));

    for (const vector of trust.offerProofs.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const proof = parseJSONObject(vector.proof);
            const anchor = TrustAnchor.fromJSON(parseJSON(vector.trustAnchor));
            const optionsOf = (query: {
                readonly evseId: string;
                readonly eMobilityProviderId?: string;
            }): { evseId: string; at: string; eMobilityProviderId?: string } => ({
                evseId: query.evseId,
                at: vector.at,
                ...(query.eMobilityProviderId === undefined ? {} : { eMobilityProviderId: query.eMobilityProviderId }),
            });
            const options = optionsOf(vector);
            const verify = (): VerifiedChargingTariffOffers => verifyChargingTariffOffers(anchor, proof, options);

            expect(etagToText(ChargingStationProof.parse({ ...proof, attestations: [] }).calculate().eTag)).toBe(vector.root);

            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(verify).toThrow();
                else verify();
                return;
            }

            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                verifyChargingTariffOffers(
                    anchor,
                    parseJSONObject(vector.control ?? '{}'),
                    optionsOf(vector.controlQuery ?? vector),
                );
                expect(verify).toThrow(vector.reason ?? '');
                return;
            }

            const offers = verify();
            const expected = vector.result;
            expect(expected).toBeDefined();

            expect(offers.timeZone).toBe(expected?.timeZone);
            expect(idsOf(offers.regularTariffs)).toEqual(expected?.regularTariffIds);
            expect(offers.provider !== undefined).toBe(expected?.providerPresent);
            expect(idsOf(offers.operatorCoveringOffers)).toEqual(expected?.operatorCoveringOfferIds);
            expect(idsOf(offers.operatorApplicableOffers)).toEqual(expected?.operatorApplicableOfferIds);
            expect(idsOf(offers.providerCoveringOffers)).toEqual(expected?.providerCoveringOfferIds);
            expect(offers.providerApplicableOffer?.['@id']).toBe(expected?.providerApplicableOfferId);
            expect(idsOf(offers.applicableOffers)).toEqual(expected?.applicableOfferIds);
            expect(offers.exhaustionStatus).toBe('not-proven');
            expect(offers.sessionEligibility).toBe('not-proven');
        });
});

describe('Golden vectors: what the C# examples published, frozen', () => {
    for (const vector of history.versions.filter(applies))
        it(vector.id, () => {
            const network = RoamingNetwork.parse(runDocument(vector));
            expect(network.id).toBe(vector.roamingNetworkId);
            expect(network.eTags().map(etagToText)).toEqual(vector.eTags);
        });

    for (const vector of history.commits.filter(applies))
        it(vector.id, () => {
            const commit = Commit.parse(runDocument(vector));
            expect([commit.id, commit.roamingNetworkId, commit.epoch, commit.revision, commit.identificationHash]).toEqual([
                vector.commitId,
                vector.roamingNetworkId,
                vector.epoch,
                vector.revision,
                vector.hashAlgorithm,
            ]);
            expect(commit.eTags.map(etagToText)).toEqual(vector.eTags);
        });

    for (const vector of history.checkpoints.filter(applies))
        it(vector.id, () => {
            const checkpoint = Checkpoint.parse(runDocument(vector));
            expect([
                checkpoint.id,
                checkpoint.roamingNetworkId,
                checkpoint.epoch,
                checkpoint.sequence,
                checkpoint.revision,
                checkpoint.commitId,
                checkpoint.isFinal,
            ]).toEqual([
                vector.checkpointId,
                vector.roamingNetworkId,
                vector.epoch,
                vector.sequence,
                vector.revision,
                vector.commitId,
                vector.final,
            ]);
        });

    for (const vector of history.checkpointProofs.filter(applies))
        it(vector.id, () => {
            const proof = CheckpointProof.parse(runDocument(vector));
            expect([proof.checkpointId, proof.commitId]).toEqual([vector.checkpointId, vector.commitId]);
            proof.verify(Checkpoint.parse(runDocument(vector.checkpoint)));
        });

    for (const vector of history.priceStatements.filter(applies))
        it(vector.id, () => {
            const statement = PriceStatement.parse(runDocument(vector));
            expect([statement.sequence, statement.digestHex(), statement.previous]).toEqual([
                vector.sequence,
                vector.digest,
                vector.previous,
            ]);
        });

    for (const vector of history.trustAnchors.filter(applies))
        it(vector.id, () => {
            const text = runText(vector.file).trim();
            const anchor = TrustAnchor.parse(text);
            expect([anchor.id, anchor.urls, anchor.keys, anchor.minConsensus]).toEqual([
                vector.roamingNetworkId,
                vector.urls,
                vector.keys,
                vector.minConsensus,
            ]);
            expect(canonicalJSON(anchor.toJSON())).toBe(vector.json);
            expect(anchor.toQRCode()).toBe(text);
        });

    for (const vector of history.stationProofs.filter(applies))
        it(vector.id, () => {
            const proof = ChargingStationProof.parse(runDocument(vector));
            const anchor = TrustAnchor.parse(runText(vector.trustAnchor));

            expect([etagToText(proof.calculate().eTag), proof.commitId, proof.revision]).toEqual([
                vector.root,
                vector.commitId,
                vector.revision,
            ]);

            proof.verify(anchor, vector.at);

            for (const station of vector.chargingStations)
                for (const evseId of station.evseIds) {
                    const verified = verifyChargingStation(anchor, proof, { at: vector.at, evseId });
                    if (station.chargingStationId !== null)
                        expect(verified.chargingStation['@id']).toBe(station.chargingStationId);
                }
        });

    for (const vector of history.replays.filter(applies))
        it(`${vector.id}: ${vector.description}`, () => {
            // The replay checks the content; who may sign commits and checkpoints is the verifier's business, not its.
            expect(vector.commitAndCheckpointSignatures).toBe('unchecked');

            replay(vector.steps, step => runDocument(step.file ?? ''));
        });
});

/**
 * How a replay takes what it replays, as its `commitAndCheckpointSignatures: "unchecked"` says: its content checked, its
 * snapshot unanchored and its signatures taken as they are. Who may sign is the verifier's business, not the replay's.
 */
const UNCHECKED: SnapshotOptions = { unanchored: true, verifyCommit: () => undefined, verifyCheckpoint: () => undefined };

/**
 * How a replay of poi-histories.json takes what it replays: unchecked, and where it names `requiredSignatureRoles`, every
 * commit signed in them by a key the version it leads to lets sign in it (S24), for every step of the replay.
 */
const optionsOf = (vector: HistoryReplayVector): SnapshotOptions =>
    vector.requiredSignatureRoles === undefined
        ? UNCHECKED
        : { ...UNCHECKED, requiredSignatureRoles: vector.requiredSignatureRoles };

/**
 * Takes one step of a replay, its document given by `documentOf`, and returns the history after it: throws where the
 * history refuses it, or where the head is not the one expected.
 */
function replayStep(
    current: History | undefined,
    step: ReplayStep,
    documentOf: (step: DocumentStep) => JSONValue,
    options: SnapshotOptions = UNCHECKED,
): History {
    const now = (): History => {
        if (current === undefined) throw new Error('A replay starts with a snapshot!');
        return current;
    };

    switch (step.op) {
        case 'fromSnapshot':
            return History.fromSnapshot(documentOf(step), options);

        case 'append': {
            const commits = documentOf(step);
            if (isArray(commits)) now().appendAll(commits);
            else now().append(commits);
            return now();
        }

        // With the price and status statements the checkpoint names, where the step names their documents (12.3, 12.6).
        case 'takeCheckpoint': {
            const statements = (name: string | undefined): JSONValue | undefined =>
                name === undefined ? undefined : documentOf({ op: 'takeCheckpoint', document: name });
            const priceStatements = statements(step.priceStatements);
            const statusStatements = statements(step.statusStatements);
            now().takeCheckpoint(
                documentOf(step),
                priceStatements === undefined && statusStatements === undefined
                    ? undefined
                    : {
                          ...(priceStatements === undefined ? {} : { priceStatements }),
                          ...(statusStatements === undefined ? {} : { statusStatements }),
                      },
            );
            return now();
        }

        case 'startNextEpoch': {
            const next = now().startNextEpoch();
            expect(next.root.commit.id).toBe(step.genesisCommitId);
            return next;
        }

        case 'expectHead':
            expect([now().epoch.number, now().head.commit.revision, now().head.commit.id]).toEqual([
                step.epoch,
                step.revision,
                step.commitId,
            ]);
            if (step.eTags !== undefined) expect(now().head.network.eTags().map(etagToText)).toEqual(step.eTags);
            return now();
    }
}

/** Takes the steps of a replay one after the other: the history after the last one. */
const replay = (
    steps: readonly ReplayStep[],
    documentOf: (step: DocumentStep) => JSONValue,
    options: SnapshotOptions = UNCHECKED,
): History | undefined =>
    steps.reduce<History | undefined>((current, step) => replayStep(current, step, documentOf, options), undefined);

describe('Golden vectors: histories WWCPPOIConformanceTests signed, what they take and refuse', () => {
    for (const vector of histories.replays.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            // The replay checks the content; who may sign commits and checkpoints is the verifier's business, not its.
            expect(vector.commitAndCheckpointSignatures).toBe('unchecked');

            const documentOf = (step: DocumentStep): JSONValue => historyDocument(vector.history, step.document);
            const options = optionsOf(vector);

            if (vector.expected === 'accepted') {
                // A known deviation pinned: once it is taken, the marker goes in WWCPPOIConformanceTests.
                if (deviates(vector)) expect(() => replay(vector.steps, documentOf, options)).toThrow();
                else replay(vector.steps, documentOf, options);
                return;
            }

            const before = vector.steps.slice(0, -1);
            const last = vector.steps.at(-1);

            if (last === undefined || vector.control === undefined)
                throw new Error(`The refusal ${vector.id} names no step to refuse, or no control`);

            // The control: in place of the refused document, the one refused but for what the replay is about is taken; an
            // object control replaces the fields of the last step it names (the document, the price statements).
            replay(
                [
                    ...before,
                    typeof vector.control === 'string' ? { ...last, document: vector.control } : { ...last, ...vector.control },
                ],
                documentOf,
                options,
            );

            const current = replay(before, documentOf, options);

            // Refused for what the vector is about, where it names it; a known deviation pinned: once it is refused, the
            // marker goes in WWCPPOIConformanceTests.
            if (deviates(vector)) replayStep(current, last, documentOf, options);
            else if (vector.reason === undefined) expect(() => replayStep(current, last, documentOf, options)).toThrow();
            else expect(() => replayStep(current, last, documentOf, options)).toThrow(vector.reason);
        });
});

/**
 * Holds a chain of key statements to what its vector expects: the last statement verified and the holder of every identity
 * key trusted then, or the reason, in its words; where it ends with what the cryptography says, up to there.
 */
function expectChain(
    vector: KeyStatementChainOutcome & { knownDeviations?: readonly string[] },
    verify: () => { verified: KeyStatement; holderOf: Map<string, string>; last: KeyStatement | undefined },
): void {
    if (deviates(vector)) throw new Error('This library is known to deviate in no chain of key statements');

    if (vector.expected === 'accepted') {
        const { verified, holderOf, last } = verify();
        expect(verified).toBe(last);
        expect(Object.fromEntries([...holderOf].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))).toEqual(
            Object.fromEntries(Object.entries(vector.holderOf ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))),
        );
        return;
    }

    if (vector.reason === undefined) throw new Error('A chain of key statements refused names its reason');

    expect(verify).toThrow(vector.reason);
}

describe('Golden vectors: trust anchors by themselves, as JSON, as the text of their QR code and as their URL (8.6)', () => {
    for (const vector of trust.trustAnchors.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const read = (text: string): TrustAnchor => {
                const form: string = vector.form;
                if (form === 'json') return TrustAnchor.fromJSON(parseJSON(text));
                if (form === 'text') return TrustAnchor.parse(text);
                throw new Error(
                    `A trust anchor as '${form}' is not known to these tests: the vector files are newer than the tests!`,
                );
            };

            if (vector.expected === 'accepted') {
                if (deviates(vector)) {
                    expect(() => read(vector.trustAnchor)).toThrow();
                    return;
                }
                const anchor = read(vector.trustAnchor);
                expect(canonicalJSON(anchor.toJSON())).toBe(vector.json);
                expect(anchor.toQRCode()).toBe(vector.qrCode);
                return;
            }

            if (vector.control === undefined || vector.reason === undefined)
                throw new Error(`The refusal ${vector.id} names no control, or no reason`);

            // The control: a trust anchor of the same form, what the vector is about given otherwise, is taken.
            read(vector.control);

            if (deviates(vector)) read(vector.trustAnchor);
            else expect(() => read(vector.trustAnchor)).toThrow(vector.reason);
        });
});

describe('Golden vectors: the key statements of an operator one after the other, from identity keys trusted to the last of them (8.6)', () => {
    for (const vector of trust.keyStatementChains.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            expectChain(vector, () => {
                const statements = KeyStatement.parseChain(parseJSON(vector.keyStatements));
                return {
                    ...KeyStatement.verifyChain(statements, vector.trustedHolders, {
                        minConsensus: vector.minConsensus ?? 1,
                        at: Date.parse(vector.at),
                        otherIdentityKeys: (vector.otherIdentityKeys ?? []).map(key => POIPublicKey.parse(parseJSON(key))),
                    }),
                    last: statements.at(-1),
                };
            });
        });

    for (const vector of history.keyStatementChains.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const anchor = TrustAnchor.parse(runText(vector.trustAnchor).trim());
            expectChain(vector, () => {
                const statements = KeyStatement.parseChain(runDocument(vector));
                return {
                    ...KeyStatement.verifyChain(statements, anchor.holders, {
                        minConsensus: anchor.minConsensus,
                        at: Date.parse(vector.at),
                    }),
                    last: statements.at(-1),
                };
            });
        });
});

describe('Golden vectors: snapshots of another server, a history started from them only anchored in the trust anchor', () => {
    for (const vector of histories.anchoredSnapshots.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            // What anchors the history is checked against the trust anchor; the other signatures are the verifier's business.
            expect(vector.commitAndCheckpointSignatures).toBe('unchecked');
            expect(['head', 'checkpoint']).toContain(vector.snapshot);

            // As a server or client starts from another server (10.5): from a snapshot of the head with the attestations it
            // carries, or of a checkpoint with its signatures, at the time given.
            const start = (snapshot: AnchoredSnapshotCase): History =>
                History.fromSnapshot(historyDocument(vector.history, snapshot.document), {
                    trustAnchor: TrustAnchor.fromJSON(parseJSON(snapshot.trustAnchor)),
                    at: snapshot.at,
                    verifyCommit: () => undefined,
                    verifyCheckpoint: () => undefined,
                });

            if (vector.expected === 'accepted') {
                start(vector);
                return;
            }

            if (vector.control === undefined) throw new Error(`The refusal ${vector.id} names no control`);

            // The control: the snapshot, the trust anchor and the time, what the vector is about given otherwise, taken.
            start(vector.control);

            if (deviates(vector)) start(vector);
            else if (vector.reason === undefined) expect(() => start(vector)).toThrow();
            else expect(() => start(vector)).toThrow(vector.reason);
        });
});

describe('Golden vectors: conflicting tips and quorum-anchored head selection (5.3)', () => {
    for (const vector of histories.headSelections.filter(applies))
        it(`${vector.id}: ${vector.description}`, () => {
            const select = ({ root, commits, checkpoints, attestations }: HeadSelectionCase): HeadSelectionResult => {
                const given = attestations === undefined ? [] : historyDocument(vector.history, attestations);
                return selectCanonicalHead({
                    root: historyDocument(vector.history, root),
                    commits: commits.map(name => historyDocument(vector.history, name)),
                    checkpoints: (checkpoints ?? []).map(name => historyDocument(vector.history, name)),
                    attestations: isArray(given) ? given : [],
                    at: vector.at,
                });
            };

            if (vector.expected === 'accepted') {
                if (vector.result === undefined) throw new Error(`The head selection ${vector.id} names no result`);

                // A known deviation pinned: it still chooses otherwise, or refuses.
                if (deviates(vector)) {
                    let chosen: HeadSelectionResult | undefined;
                    try {
                        chosen = select(vector);
                    } catch {
                        chosen = undefined;
                    }
                    expect(chosen).not.toEqual(vector.result);
                } else expect(select(vector)).toEqual(vector.result);
                return;
            }

            if (vector.control === undefined) throw new Error(`The refusal ${vector.id} names no control`);

            // The control: the same head selection, what the vector is about given otherwise, is taken.
            select({ ...vector, ...vector.control });

            if (deviates(vector)) select(vector);
            else if (vector.reason === undefined) expect(() => select(vector)).toThrow();
            else expect(() => select(vector)).toThrow(vector.reason);
        });
});

describe('Golden vectors: what must be refused', () => {
    /**
     * What a vector of its kind checks of the given document: throws when it is refused. Of the control, every document as
     * published, also the price statements a checkpoint names.
     */
    function check(vector: RefusalVector, document: JSONValue | undefined, control = false): void {
        const need = <T>(value: T | undefined, what: string): T => {
            if (value === undefined) throw new Error(`The vector ${vector.id} names no ${what}!`);
            return value;
        };

        switch (vector.kind) {
            case 'commit':
                Commit.parse(document);
                return;
            case 'checkpoint':
                Checkpoint.parse(document);
                return;
            case 'version':
                RoamingNetwork.parse(document);
                return;
            case 'trustAnchor':
                TrustAnchor.parse(need(vector.text, 'text'));
                return;

            case 'checkpointProof':
                CheckpointProof.parse(document).verify(Checkpoint.parse(runDocument(need(vector.checkpoint, 'checkpoint'))));
                return;

            case 'stationProof':
                ChargingStationProof.parse(document).verify(
                    TrustAnchor.parse(runText(need(vector.trustAnchor, 'trust anchor'))),
                    need(vector.at, 'time'),
                );
                return;

            case 'priceStatement': {
                const statement = PriceStatement.parse(document);
                const network = RoamingNetwork.parse(runDocument(need(vector.keysFrom, 'version with the keys')));
                const operator = need(
                    network.chargingStationOperator(statement.signer),
                    `charging station operator '${statement.signer}'`,
                );
                statement.verify(network.id, statement.signer, POIPublicKey.parseAll(operator['signingKeys'], 'signing keys'));
                return;
            }

            // A price statement against the roaming network as it names its entity: taken by an app with the proof of the
            // station of the entity, verified against the trust anchor at the time of the vector.
            case 'entityPriceStatement': {
                const at = need(vector.at, 'time');
                const station = verifyChargingStation(
                    TrustAnchor.parse(runText(need(vector.trustAnchor, 'trust anchor'))),
                    runDocument(need(vector.stationProof, 'station proof')),
                    { at },
                );
                verifyPriceStatements(station, [need(document, 'price statement')], { at });
                return;
            }

            // The price statements a checkpoint names, checked against it.
            case 'checkpointPriceStatements': {
                const statements = need(vector.priceStatements, 'price statements');
                verifyCheckpointPriceStatements(
                    Checkpoint.parse(document),
                    parsePriceStatements(control ? runDocument(statements) : patched(statements)),
                );
                return;
            }
        }
    }

    for (const vector of refusals.vectors.filter(applies))
        it(`${vector.id} (${vector.kind}): ${vector.description}`, () => {
            const document = vector.document === undefined ? undefined : patched(vector.document);

            // The control: the document as published passes the same check, so the refusal is the patch's doing.
            if (vector.document !== undefined && vector.document.patch.length > 0)
                check(vector, runDocument(vector.document), true);

            // Refused for what the vector is about, where it names it.
            if (deviates(vector)) check(vector, document);
            else if (vector.reason === undefined)
                expect(() => {
                    check(vector, document);
                }).toThrow();
            else
                expect(() => {
                    check(vector, document);
                }).toThrow(vector.reason);
        });
});

describe('Golden vectors: the QI-Digital documents of example A14, checked as WWCP_POI checks them', () => {
    /** What the case of a vector names besides its document: an error of the vector when it names none, no refusal. */
    const need = <T>(value: T | undefined, what: string): T => {
        if (value === undefined) throw new Error(`The case names no ${what}!`);
        return value;
    };

    // The roaming network and the certificate of conformity of a case are no documents under test: they must read.
    const networkOf = (given: QIDigitalCase): RoamingNetwork =>
        RoamingNetwork.parse(patched(need(given.network, 'roaming network')));

    const certificateOf = (given: QIDigitalCase): DigitalCertificateOfConformity =>
        DigitalCertificateOfConformity.parse(patched(need(given.certificate, 'certificate of conformity')));

    /** The energy meter of the EVSE of the case, as its roaming network has it at runtime: of its effective charging station operator (8.1). */
    function meterOf(given: QIDigitalCase): QIDigitalItem {
        const operatorId = need(given.chargingStationOperatorId, 'charging station operator');
        const operator = need(networkOf(given).chargingStationOperator(operatorId), `charging station operator '${operatorId}'`);
        const objects = (value: JSONValue | undefined): JSONObject[] => (isArray(value) ? value.filter(isObject) : []);
        const meter = objects(effectiveChargingStationOperator(operator)['chargingPools'])
            .flatMap(pool => objects(pool['chargingStations']))
            .flatMap(station => objects(station['EVSEs']))
            .find(evse => evse['@id'] === given.evseId)?.['energyMeter'];

        if (!isObject(meter))
            throw new Error(`The roaming network of the case has no energy meter of the EVSE '${given.evseId ?? ''}'!`);

        return QIDigitalItem.ofEnergyMeter(meter);
    }

    /** The check of the vector, of the given case: read, then verified, checked against the certificate, or covering the meter. Throws when it is refused. */
    function check(vector: QIDigitalVector, given: QIDigitalCase): void {
        // The calibration certificate of the PTB as XML (concepts/QIDigital.md 3.4): a text, read as it is given.
        if (vector.kind === 'ptbCalibrationCertificate') {
            if (vector.check !== 'verify')
                throw new Error(
                    `An XML calibration certificate is not checked by '${vector.check}' in these tests: the vector files are newer than the tests!`,
                );
            PTBCalibrationCertificate.parse(qiDigitalText(given.document)).verify(networkOf(given), given.at);
            return;
        }

        const document = qiDigitalDocument(given.document);

        switch (vector.check) {
            case 'verify': {
                const network = networkOf(given);
                const at = need(given.at, 'time');
                switch (vector.kind) {
                    case 'certificateOfConformity':
                        DigitalCertificateOfConformity.parse(document).verify(network, at);
                        return;
                    case 'declarationOfConformity':
                        DigitalDeclarationOfConformity.parse(document).verify(network, at);
                        return;
                    case 'calibrationCertificate':
                        DigitalCalibrationCertificate.parse(document).verify(network, at);
                        return;
                }
                throw new Error(
                    `A QI-Digital document of the kind '${String(vector.kind)}' is unknown to these tests: the vector files are newer than the tests!`,
                );
            }

            // No signature is looked at: the certificate's own verify says whether it is valid.
            case 'certificate':
                DigitalDeclarationOfConformity.parse(document).verifyCertificate(certificateOf(given));
                return;

            case 'cover':
                DigitalCertificateOfConformity.parse(document).cover(meterOf(given));
                return;
        }

        throw new Error(
            `The QI-Digital check '${String(vector.check)}' is unknown to these tests: the vector files are newer than the tests!`,
        );
    }

    it('takes the documents of the frozen run of poi-history.json', () => {
        expect(qiDigital.run).toBe(history.run);
    });

    for (const vector of qiDigital.vectors.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            if (vector.expected === 'accepted') {
                check(vector, vector);
                return;
            }

            if (vector.control === undefined) throw new Error(`The refusal ${vector.id} names no control`);

            // The control: the same check of the documents of the run, against QA as published, taken.
            check(vector, vector.control);

            // Refused for what the vector is about, where it names it; a known deviation pinned: once it is refused, the
            // marker goes in WWCPPOIConformanceTests.
            if (deviates(vector)) check(vector, vector);
            else if (vector.reason === undefined)
                expect(() => {
                    check(vector, vector);
                }).toThrow();
            else
                expect(() => {
                    check(vector, vector);
                }).toThrow(vector.reason);
        });

    function bundlePolicyOf(policy: QIDigitalBundlePolicyCase | undefined): QIDigitalBundlePolicy | undefined {
        if (policy === undefined) return undefined;
        return {
            ...(policy.requireTypeExamination === undefined ? {} : { requireTypeExamination: policy.requireTypeExamination }),
            ...(policy.requireQualitySystemApproval === undefined
                ? {}
                : { requireQualitySystemApproval: policy.requireQualitySystemApproval }),
            ...(policy.requireDeclarationOfConformity === undefined
                ? {}
                : { requireDeclarationOfConformity: policy.requireDeclarationOfConformity }),
            ...(policy.requireCalibrationCertificate === undefined
                ? {}
                : { requireCalibrationCertificate: policy.requireCalibrationCertificate }),
            ...(policy.requireCompleteDeclarationCertificates === undefined
                ? {}
                : { requireCompleteDeclarationCertificates: policy.requireCompleteDeclarationCertificates }),
            ...(policy.requirePassingCalibration === undefined
                ? {}
                : { requirePassingCalibration: policy.requirePassingCalibration }),
            ...(policy.requireNotDueForRecalibration === undefined
                ? {}
                : { requireNotDueForRecalibration: policy.requireNotDueForRecalibration }),
            ...(policy.requireAccreditedCalibration === undefined
                ? {}
                : { requireAccreditedCalibration: policy.requireAccreditedCalibration }),
            ...(policy.revokedKeyIds === undefined
                ? {}
                : { revocations: policy.revokedKeyIds.map(keyId => ({ keyId, invalidFrom: 0 })) }),
        };
    }

    interface CheckedBundle {
        readonly bundle: VerifiedQIDigitalBundle;
        readonly requiredBodyIds: readonly string[];
        readonly requiredLaboratoryIds: readonly string[];
    }

    function checkBundle(given: QIDigitalBundleCase): CheckedBundle {
        const documents = given.documents.map(ref => qiDigitalDocument(ref));
        const xmlDocuments = (given.xmlDocuments ?? []).map(ref => qiDigitalText(ref));
        const requiredBodyIds = qiDigitalBodyIds(documents);
        const requiredLaboratoryIds = qiDigitalLaboratoryIds(documents, xmlDocuments);
        const policy = bundlePolicyOf(given.policy);
        const common = {
            documents,
            ...(xmlDocuments.length === 0 ? {} : { xmlDocuments }),
            at: given.at,
            ...(given.chargingStationOperatorId === undefined
                ? {}
                : { chargingStationOperatorId: given.chargingStationOperatorId }),
            ...(given.chargingStationId === undefined ? {} : { chargingStationId: given.chargingStationId }),
            ...(given.evseId === undefined ? {} : { evseId: given.evseId }),
            ...(given.meterSource === undefined ? {} : { meterSource: given.meterSource }),
            ...(given.meterId === undefined ? {} : { meterId: given.meterId }),
            ...(policy === undefined ? {} : { policy }),
        };

        if (given.network !== undefined)
            return {
                bundle: verifyQIDigitalBundle({ ...common, network: RoamingNetwork.parse(patched(given.network)) }),
                requiredBodyIds,
                requiredLaboratoryIds,
            };

        if (given.trustAnchor === undefined || given.stationProof === undefined)
            throw new Error('The QI-Digital bundle case names neither network nor trustAnchor + stationProof');

        return {
            bundle: verifyQIDigitalBundle({
                ...common,
                trust: parseJSON(given.trustAnchor),
                stationProof: parseJSON(given.stationProof),
            }),
            requiredBodyIds,
            requiredLaboratoryIds,
        };
    }

    for (const vector of qiDigital.bundles.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            if (vector.expected === 'accepted') {
                const { bundle, requiredBodyIds, requiredLaboratoryIds } = checkBundle(vector);
                expect({
                    trustSource: bundle.trustSource,
                    complianceLevel: bundle.complianceLevel,
                    targetItemType: bundle.targetItem?.type,
                    targetItemId: bundle.targetItem?.id,
                    validUntil: bundle.validUntil === undefined ? undefined : new Date(bundle.validUntil).toISOString(),
                    documentIds: bundle.documents.map(doc => doc.id),
                    requiredBodyIds,
                    requiredLaboratoryIds,
                }).toEqual(vector.result);
                return;
            }

            if (vector.control === undefined) throw new Error(`The bundle refusal ${vector.id} names no control`);

            checkBundle(vector.control);

            if (deviates(vector)) checkBundle(vector);
            else if (vector.reason === undefined)
                expect(() => {
                    checkBundle(vector);
                }).toThrow();
            else
                expect(() => {
                    checkBundle(vector);
                }).toThrow(vector.reason);
        });
});

describe('Golden vectors: the amounts of EV Taler, what a step and a session cost', () => {
    /** The rates of the charging tariff of a vector, priced by its own elements, or why it has none. */
    function ratesOf(vector: EVTalerVector): EVTalerRates | { readonly reason: string } {
        // Read as POI reads JSON: the tariff is given as text, for the text of its numbers matters.
        const tariff = parseJSON(vector.tariff);

        if (!isObject(tariff)) throw new Error('The charging tariff of the vector is no JSON object');

        const elements = tariff['elements'];

        return EVTalerRates.of(vector.currency, tariff, isArray(elements) ? elements.filter(isObject) : []);
    }

    function pricedBy(vector: EVTalerVector): EVTalerRates {
        const rates = ratesOf(vector);
        if (!(rates instanceof EVTalerRates)) throw new Error(`The charging tariff of the vector has no rates: ${rates.reason}`);
        return rates;
    }

    function decimalOf(text: string | undefined): NetDecimal {
        const value = text === undefined ? undefined : NetDecimal.parse(text);
        if (value === undefined) throw new Error(`The vector gives no decimal: '${text ?? ''}'`);
        return value;
    }

    /** The rates as a vector gives them: decimals as texts without trailing zeros, each where the tariff has it. */
    function given(rates: EVTalerRates): EVTalerRatesGiven {
        const written = (value: NetDecimal | undefined): string | undefined =>
            value === undefined ? undefined : writeDecimal(value);
        return JSON.parse(
            JSON.stringify({
                energyPerKWh: written(rates.energyPerKWh),
                energyStepWh: written(rates.energyStepWh),
                timePerHour: written(rates.timePerHour),
                timeStepSeconds: written(rates.timeStepSeconds),
                flatFee: written(rates.flatFee),
            }),
        ) as EVTalerRatesGiven;
    }

    it('names the frozen run of poi-history.json', () => {
        expect(evTaler.run).toBe(history.run);
    });

    for (const vector of evTaler.vectors.filter(applies))
        it(`${vector.id} (${vector.check}, ${vector.expected}): ${vector.description}`, () => {
            // Of the file, not of its type: a newer file may expect otherwise.
            const expected: string = vector.expected;

            if (expected !== 'priced' && expected !== 'notPriced')
                throw new Error(
                    `A vector expecting '${expected}' is not known to these tests: the vector files are newer than the tests!`,
                );

            switch (vector.check) {
                case 'rates': {
                    const rates = ratesOf(vector);

                    // A known deviation pinned: once it has none, the marker goes in WWCPPOIConformanceTests.
                    if (vector.expected === 'notPriced') {
                        if (deviates(vector)) {
                            expect(rates).toBeInstanceOf(EVTalerRates);
                            return;
                        }
                        expect(rates).toEqual({ reason: vector.reason });
                        return;
                    }

                    if (!(rates instanceof EVTalerRates)) throw new Error(`The charging tariff has no rates: ${rates.reason}`);

                    expect(rates.currency).toBe(vector.currency);

                    if (deviates(vector)) {
                        expect(given(rates)).not.toEqual(vector.rates);
                        return;
                    }

                    expect(given(rates)).toEqual(vector.rates);
                    return;
                }

                case 'step': {
                    const price = pricedBy(vector).stepPrice(EVTalerCovers.parse(vector.covers));

                    if (vector.expected === 'notPriced') {
                        if (deviates(vector)) {
                            expect(price).toBeInstanceOf(NetDecimal);
                            return;
                        }
                        expect(price).toBe(vector.reason);
                        return;
                    }

                    if (typeof price === 'string') throw new Error(price);

                    if (deviates(vector)) {
                        expect(writeAmount(price, vector.currency)).not.toBe(vector.price);
                        return;
                    }

                    expect(writeAmount(price, vector.currency)).toBe(vector.price);
                    return;
                }

                case 'session': {
                    const { durationMs } = vector;

                    if (durationMs === undefined)
                        throw new Error(
                            'The price of a session is one of its duration: the vector files are newer than the tests!',
                        );

                    const rates = pricedBy(vector);
                    const energy = decimalOf(vector.energy);
                    const priced = (): string => writeAmount(rates.sessionPrice(energy, durationMs), vector.currency);

                    if (vector.expected === 'notPriced') {
                        if (deviates(vector)) priced();
                        else expect(priced).toThrow(new POIError(vector.reason ?? ''));
                        return;
                    }

                    const price = priced();

                    if (deviates(vector)) {
                        expect(price).not.toBe(vector.price);
                        return;
                    }

                    expect(price).toBe(vector.price);
                    return;
                }

                default:
                    throw new Error(
                        `A check '${String(vector.check)}' is not known to these tests: the vector files are newer than the tests!`,
                    );
            }
        });

    function need<T>(value: T | undefined, what: string): T {
        if (value === undefined) throw new Error(`Expected ${what} to be defined`);
        return value;
    }

    function expectRefusalReason(actual: string, expected: string | undefined): void {
        const wanted = need(expected, 'reason');
        if (wanted.endsWith(':'))
            expect(actual.startsWith(wanted), `Expected reason starting with "${wanted}", got "${actual}"`).toBe(true);
        else expect(actual).toBe(wanted);
    }

    function runCheck<T>(fn: () => T): { ok: true; value: T } | { ok: false; reason: string } {
        try {
            return { ok: true, value: fn() };
        } catch (error) {
            return { ok: false, reason: error instanceof Error ? error.message : String(error) };
        }
    }

    function merchantOf(merchantBaseURL: string): EVTalerMerchant {
        return {
            merchantBaseURL,
            merchantPublicKey: 'ESMBKNR5CMZPAYH9AD0QNKCPYSJSE0EN5MH4FMPKN683R63HMD3G',
            exchanges: [
                {
                    masterPublicKey: 'F80MFRG8HVH6R9CQ47KRFQSJP3T6DBJ4K1D9B703RJY3Z39TBMJ0',
                    baseURL: 'https://exchange.demo.taler.net/',
                    currency: 'EUR',
                    name: [['en', 'Demo']],
                },
            ],
        };
    }

    function evidenceOf(vector: { evidenceFile: string; trustAnchor: string; at: string; evseId: string }): {
        station: VerifiedChargingStation;
        priceStatements: JSONValue;
        contractTerms: readonly JSONValue[];
    } {
        const evidence = runDocument(vector.evidenceFile);
        if (!isObject(evidence)) throw new Error(`Evidence '${vector.evidenceFile}' is no JSON object`);

        const anchor = TrustAnchor.parse(runText(vector.trustAnchor));
        const station = verifyChargingStation(anchor, evidence['stationProof'] ?? null, { at: vector.at, evseId: vector.evseId });
        const terms = evidence['contractTerms'];

        return {
            station,
            priceStatements: evidence['priceStatements'] ?? [],
            contractTerms: isArray(terms) ? terms : [],
        };
    }

    function verifyOCMF(value: EVTalerSignedMeterValue, key: EVTalerMeasurementKey): EVTalerMeterReading {
        if (value.encodingMethod !== 'OCMF') throw new Error(`Unsupported encoding method '${value.encodingMethod}'!`);

        const text = Buffer.from(value.signedMeterData, 'base64').toString('utf8');
        const parts = text.split('|');

        if (parts.length !== 3 || parts[0] !== 'OCMF') throw new Error('Malformed OCMF frame!');

        const payloadText = need(parts[1], 'OCMF payload');
        const sigText = need(parts[2], 'OCMF signature');
        const sig = JSON.parse(sigText) as { SD?: string };
        if (sig.SD === undefined || sig.SD.length === 0) throw new Error('Missing OCMF signature!');

        const pub = createPublicKey({ key: Buffer.from(key.key), format: 'der', type: 'spki' });
        if (!cryptoVerify('sha256', Buffer.from(payloadText, 'utf8'), pub, Buffer.from(sig.SD, 'hex')))
            throw new Error('Invalid OCMF signature!');

        const payload = parseJSON(payloadText);
        if (!isObject(payload)) throw new Error('OCMF payload is no JSON object!');

        const serial = payload['MS'];
        const rdList = payload['RD'];
        const rd = isArray(rdList) && isObject(rdList[0]) ? rdList[0] : undefined;
        const tmRaw = rd?.['TM'];
        const rv = rd?.['RV'];

        if (typeof serial !== 'string' || typeof tmRaw !== 'string' || !(rv instanceof Decimal))
            throw new Error('Malformed OCMF reading!');

        const tmHead = need(tmRaw.split(' ')[0], 'OCMF timestamp');
        const tmIso = tmHead.replace(',', '.').replace('+0000', 'Z');
        return {
            meterSerialNumber: serial,
            timestamp: Date.parse(tmIso),
            energy: NetDecimal.of(rv),
        };
    }

    function verifyFixtureSteps(
        station: VerifiedChargingStation,
        priceStatements: JSONValue,
        contractTerms: readonly JSONValue[],
        count: number,
    ): EVTalerVerifiedStep[] {
        const result: EVTalerVerifiedStep[] = [];
        for (let i = 0; i < count; i++) {
            const terms = EVTalerContractTerms.parse(contractTerms[i]);
            result.push(terms.verify(station, priceStatements, i === 0 ? undefined : result[i - 1], verifyOCMF));
        }
        return result;
    }

    for (const vector of evTaler.payURIs.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const result = runCheck(() => {
                const payURI = EVTalerPayURI.parse(vector.uri);
                if (vector.merchantBaseURL !== undefined) payURI.verify(merchantOf(vector.merchantBaseURL));
                return payURI;
            });

            if (vector.expected === 'refused') {
                if (deviates(vector)) {
                    expect(result.ok).toBe(true);
                    return;
                }
                expect(result.ok).toBe(false);
                if (!result.ok) expectRefusalReason(result.reason, vector.reason);
                return;
            }

            if (deviates(vector)) {
                expect(result.ok).toBe(false);
                return;
            }
            if (!result.ok) throw new Error(result.reason);

            const parsed = need(vector.parsed, 'parsed');
            expect(result.value.merchantBaseURL).toBe(parsed.merchantBaseURL);
            expect(result.value.orderId).toBe(parsed.orderId);
            expect(result.value.sessionId).toBe(parsed.sessionId);
            expect(result.value.claimToken).toBe(parsed.claimToken);
        });

    for (const vector of evTaler.steps.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const doc = patched(vector.document);
            const result = runCheck(() => EVTalerStep.parse(doc));

            if (vector.expected === 'refused') {
                if (deviates(vector)) {
                    expect(result.ok).toBe(true);
                    return;
                }
                expect(result.ok).toBe(false);
                if (!result.ok) expectRefusalReason(result.reason, vector.reason);
                return;
            }

            if (deviates(vector)) {
                expect(result.ok).toBe(false);
                return;
            }
            if (!result.ok) throw new Error(result.reason);

            expect(canonicalJSON(result.value.toJSON())).toBe(vector.canonical);
        });

    for (const vector of evTaler.signedMeterValues.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const { station } = evidenceOf(vector);
            const doc = patched(vector.document);
            const result = runCheck(() =>
                verifyMeterValue(station, vector.evseId, EVTalerSignedMeterValue.parse(doc), verifyOCMF),
            );

            if (vector.expected === 'refused') {
                if (deviates(vector)) {
                    expect(result.ok).toBe(true);
                    return;
                }
                expect(result.ok).toBe(false);
                if (!result.ok) expectRefusalReason(result.reason, vector.reason);
                return;
            }

            if (deviates(vector)) {
                expect(result.ok).toBe(false);
                return;
            }
            if (!result.ok) throw new Error(result.reason);

            expect({
                keyId: result.value.keyId,
                signedBy: result.value.signedBy,
                meterSerialNumber: result.value.reading.meterSerialNumber,
                timestamp: new Date(result.value.reading.timestamp).toISOString(),
                energy: writeDecimal(result.value.reading.energy),
            }).toEqual(vector.verified);
        });

    for (const vector of evTaler.contractTerms.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const { station, priceStatements, contractTerms } = evidenceOf(vector);
            const previous =
                vector.stepIndex > 0
                    ? verifyFixtureSteps(station, priceStatements, contractTerms, vector.stepIndex).at(-1)
                    : undefined;
            const payURI = vector.payURI !== undefined ? EVTalerPayURI.parse(vector.payURI) : undefined;
            const doc = patched(vector.document);
            const result = runCheck(() =>
                EVTalerContractTerms.parse(doc).verify(station, priceStatements, previous, verifyOCMF, payURI),
            );

            if (vector.expected === 'refused') {
                if (deviates(vector)) {
                    expect(result.ok).toBe(true);
                    return;
                }
                expect(result.ok).toBe(false);
                if (!result.ok) expectRefusalReason(result.reason, vector.reason);
                return;
            }

            if (deviates(vector)) {
                expect(result.ok).toBe(false);
                return;
            }
            if (!result.ok) throw new Error(result.reason);

            const v = result.value;
            const actual: Record<string, string> = {
                orderId: v.terms.orderId,
                currency: v.currency,
                amount: writeAmount(v.terms.amount, v.currency),
                amountCheck: v.amountCheck,
                stepPrice: writeAmount(need(v.stepPrice, 'stepPrice'), v.currency),
            };
            if (vector.verified?.flatFee !== undefined) actual['flatFee'] = writeAmount(need(v.flatFee, 'flatFee'), v.currency);
            if (vector.verified?.reserve !== undefined) actual['reserve'] = writeAmount(need(v.reserve, 'reserve'), v.currency);
            if (vector.verified?.startEnergy !== undefined)
                actual['startEnergy'] = writeDecimal(need(v.start, 'start').reading.energy);

            expect(actual).toEqual(vector.verified);
        });

    for (const vector of evTaler.settlements.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const { station, priceStatements, contractTerms } = evidenceOf(vector);
            const steps = verifyFixtureSteps(station, priceStatements, contractTerms, vector.stepCount);
            const doc = patched(vector.document);
            const result = runCheck(() => EVTalerSettlement.parse(doc).verify(station, steps, verifyOCMF));

            if (vector.expected === 'refused') {
                if (deviates(vector)) {
                    expect(result.ok).toBe(true);
                    return;
                }
                expect(result.ok).toBe(false);
                if (!result.ok) expectRefusalReason(result.reason, vector.reason);
                return;
            }

            if (deviates(vector)) {
                expect(result.ok).toBe(false);
                return;
            }
            if (!result.ok) throw new Error(result.reason);

            const v = result.value;
            const currency = v.settlement.currency;

            expect({
                energy: writeDecimal(v.energy),
                computedPrice: writeAmount(need(v.computedPrice, 'computedPrice'), currency),
                priceCheck: v.priceCheck,
                paid: writeAmount(v.settlement.paid, currency),
                refunded: writeAmount(v.settlement.refunded, currency),
                startEnergy: writeDecimal(v.start.reading.energy),
                endEnergy: writeDecimal(v.end.reading.energy),
            }).toEqual(vector.verified);
        });
});

describe('Golden vectors: the verifier extensions, of the fixtures of ChargyWebApp', () => {
    const time = (iso: string | undefined): number => {
        if (iso === undefined) throw new Error('The vector names no time');
        return Date.parse(iso);
    };
    const given = <T>(value: T | undefined, what: string): T => {
        if (value === undefined) throw new Error(`The vector names no ${what}`);
        return value;
    };
    const text = (ref: DocumentRef): string => {
        const value = chargyDocument(ref);
        if (typeof value !== 'string') throw new Error(`${ref.file}#${ref.pointer} is no text`);
        return value;
    };

    /** The local trust of a case: every identity key of its trust anchor trusted. */
    function trustOf(trust: TrustCase | undefined): TrustContext | HistoricalTrustContext {
        const { anchor, keyStatement, at, context, clock } = given(trust, 'trust');
        const trustAnchor = TrustAnchor.parse(text(anchor));
        const statement = KeyStatement.parse(chargyDocument(keyStatement));
        return context === 'historical'
            ? HistoricalTrustContext.create(trustAnchor, statement, {
                  trustedIdentityKeyIds: trustAnchor.keys,
                  now: time(at),
                  clock: () => time(clock ?? at),
              })
            : TrustContext.create(trustAnchor, statement, { trustedIdentityKeyIds: trustAnchor.keys, at: time(at) });
    }

    const policyOf = (
        policy: VerifierPolicy | undefined,
    ): HistoricalMeterPolicy & {
        readonly publicationPolicy?: WitnessPublicationPolicy;
        readonly consentPolicy?: CustomerConsentPolicy;
    } => ({
        ...(policy?.witnesses === undefined ? {} : { witnesses: parseTrustedWitnesses(chargyDocument(policy.witnesses)) }),
        ...(policy?.requiredWitnesses === undefined ? {} : { requiredWitnesses: policy.requiredWitnesses }),
        ...(policy?.requirePublication === undefined ? {} : { requirePublication: policy.requirePublication }),
        ...(policy?.publicationPolicy === undefined
            ? {}
            : { publicationPolicy: parseWitnessPublicationPolicy(chargyDocument(policy.publicationPolicy)) }),
        ...(policy?.consentPolicy === undefined
            ? {}
            : { consentPolicy: parseCustomerConsentPolicy(chargyDocument(policy.consentPolicy)) }),
        ...(policy?.revocations === undefined
            ? {}
            : {
                  revocations: policy.revocations.map(({ keyId, invalidFrom }) => ({
                      keyId,
                      invalidFrom: Date.parse(invalidFrom),
                  })),
              }),
    });

    /**
     * A case checked as the vector says, and what both implementations give of it, normalized: identifications, the words
     * of the verdicts, counts, times in ISO 8601. A refusal throws. `says` takes what this library says beside them.
     */
    function results(kind: VerifierVector['kind'], check: VerifierCase, says: string[] = []): JSONObject {
        const request = check.request ?? {};

        switch (kind) {
            case 'meterKey':
            case 'meterKeyValidity': {
                const current = trustOf(check.trust);
                if (!(current instanceof TrustContext)) throw new Error('A meter key is bound with a current trust context');
                const binding = verifyMeterKey(current, chargyDocument(given(check.proof, 'proof')), {
                    evseId: given(request.evseId, 'EVSE'),
                    meterSerialNumber: given(request.meterSerialNumber, 'serial number'),
                    keyFormat: given(request.keyFormat, 'key format'),
                    ...(request.meterId === undefined ? {} : { meterId: request.meterId }),
                    ...(request.keyId === undefined ? {} : { keyId: request.keyId }),
                    ...(request.meterSource === undefined ? {} : { meterSource: request.meterSource }),
                    ...(request.signatureMethod === undefined ? {} : { signatureMethod: request.signatureMethod }),
                    ...(request.trustedCertificates === undefined ? {} : { trustedCertificates: request.trustedCertificates }),
                    ...(request.requireCertificateChain === undefined
                        ? {}
                        : { requireCertificateChain: request.requireCertificateChain }),
                    ...(request.acceptedCertificateAlgorithms === undefined
                        ? {}
                        : { acceptedCertificateAlgorithms: request.acceptedCertificateAlgorithms }),
                });
                // The validity of the certificates of the key, the anchor issuing the chain within it (14.1).
                if (kind === 'meterKeyValidity')
                    return {
                        certificateTrust: binding.certificateTrust,
                        certificateNotBefore:
                            binding.key.certificateNotBefore === undefined
                                ? null
                                : new Date(binding.key.certificateNotBefore).toISOString(),
                        certificateNotAfter:
                            binding.key.certificateNotAfter === undefined
                                ? null
                                : new Date(binding.key.certificateNotAfter).toISOString(),
                    };
                return {
                    evseId: binding.evseId,
                    chargingStationId: binding.chargingStationId,
                    meterSource: binding.meterSource,
                    meterId: binding.meterId,
                    meterSerialNumber: binding.meterSerialNumber,
                    signatureMethods: [...binding.signatureMethods],
                    signatureMethod: binding.signatureMethod ?? null,
                    certificateTrust: binding.certificateTrust,
                    keyId: binding.key.id,
                    keyIdScheme: binding.key.idScheme,
                    canonicalKeyId: binding.key.canonicalId,
                    algorithm: binding.key.algorithm,
                    encodings: [...binding.key.encodings],
                    association: binding.evidence.association,
                };
            }

            case 'historicalMeterEvidence': {
                const result = verifyHistoricalMeterEvidence(
                    trustOf(check.trust),
                    chargyDocument(given(check.evidence, 'evidence')),
                    {
                        evseId: given(request.evseId, 'EVSE'),
                        meterSerialNumber: given(request.meterSerialNumber, 'serial number'),
                        measurementTimes: given(request.measurementTimes, 'measurement times').map(item => time(item)),
                        keyFormat: given(request.keyFormat, 'key format'),
                        ...(request.meterId === undefined ? {} : { meterId: request.meterId }),
                        ...(request.keyId === undefined ? {} : { keyId: request.keyId }),
                        ...(request.meterSource === undefined ? {} : { meterSource: request.meterSource }),
                        ...(request.signatureMethod === undefined ? {} : { signatureMethod: request.signatureMethod }),
                        ...(request.trustedCertificates === undefined
                            ? {}
                            : { trustedCertificates: request.trustedCertificates }),
                        ...(request.requireCertificateChain === undefined
                            ? {}
                            : { requireCertificateChain: request.requireCertificateChain }),
                        ...(request.acceptedCertificateAlgorithms === undefined
                            ? {}
                            : { acceptedCertificateAlgorithms: request.acceptedCertificateAlgorithms }),
                    },
                    policyOf(check.policy),
                );
                return {
                    bindings: result.bindings.map(binding => ({
                        meterId: binding.meterId,
                        keyId: binding.key.id,
                        association: binding.evidence.association,
                    })),
                    publications: result.versions.map(version => version.publication),
                    independentTime: result.independentTime,
                };
            }

            case 'sessionPrice': {
                // The report, as WWCP_POI3 gives it: assessSessionPriceEvidence, which does not refuse a publication required
                // and not given, but names it in its diagnostics (P11).
                const result = assessSessionPriceEvidence(
                    trustOf(check.trust),
                    chargyDocument(given(check.evidence, 'evidence')),
                    {
                        evseId: given(request.evseId, 'EVSE'),
                        meterSerialNumber: given(request.meterSerialNumber, 'serial number'),
                        chargingStarted: time(request.chargingStarted),
                        startDocumentSHA256: given(request.startDocumentSHA256, 'start document'),
                    },
                    policyOf(check.policy),
                );
                says.push(...result.diagnostics);
                return {
                    signatures: result.signatures,
                    agreement: result.agreement,
                    applicability: result.applicability,
                    publication: result.publication,
                    publicationBeforeStart: result.publicationBeforeStart,
                    customerConsent: result.customerConsent,
                    witnessedBy: [...result.witnessedBy],
                    selected:
                        result.selected === undefined
                            ? null
                            : {
                                  digest: result.selected.digest,
                                  algorithm: asText(result.selected.statement['algorithm']),
                                  energyPerKWh: result.selected.rates?.energyPerKWh ?? null,
                              },
                    organizations:
                        result.publicationWitnesses === undefined ? null : [...result.publicationWitnesses.organizations],
                    requiredPublicationIncomplete: result.diagnostics.includes(
                        'Required price publication evidence is incomplete',
                    ),
                };
            }

            case 'trustTransition': {
                const basis = trustOf(check.trust);
                if (!(basis instanceof TrustContext)) throw new Error('A trust transition continues a current trust context');
                const verified = VerifiedTrustTransition.verify(
                    basis,
                    chargyDocument(given(check.operator, 'operator')),
                    TrustTransition.parse(chargyDocument(given(check.transition, 'transition'))),
                    {
                        acceptedAt: time(check.acceptedAt),
                        epoch: initialTrustEpoch(),
                        sequence: given(check.sequence, 'sequence'),
                        ...(check.previous === undefined ? {} : { previous: check.previous }),
                    },
                );
                return {
                    requiredConsensus: verified.context.requiredConsensus,
                    signedByOld: verified.signedBy.old.length,
                    signedByNext: verified.signedBy.next.length,
                    policyId: trustPolicyId(verified.context.anchor),
                    epoch: verified.epoch.number,
                };
            }

            case 'chargingDocumentKeys': {
                const keys = verifyChargingDocumentKeys(trustOf(check.trust), chargyDocument(given(check.proof, 'proof')), {
                    evseId: given(request.evseId, 'EVSE'),
                    operatorId: given(request.operatorId, 'operator'),
                    at: time(request.at),
                });
                return {
                    chargingStationId: keys.chargingStationId,
                    keys: keys.keys.map(key => ({ id: key.id, algorithm: key.algorithm })),
                };
            }

            case 'trustPolicyId':
                return { policyId: trustPolicyId(TrustAnchor.parse(text(given(check.trustAnchor, 'trust anchor')))) };

            case 'keyStatementDigest':
                return {
                    digest: trustStatementDigest(KeyStatement.parse(chargyDocument(given(check.keyStatement, 'key statement')))),
                };

            case 'offerHashes': {
                const tariff = chargyDocument(given(check.tariff, 'tariff'));
                if (!isObject(tariff)) throw new Error('The tariff is no object');
                const hashes = pricePublicationOfferHashes(
                    PriceStatement.parse(chargyDocument(given(check.priceStatement, 'price statement'))),
                    tariff,
                );
                return { priceStatementSHA256: hashes.priceStatementSHA256, tariffSHA256: hashes.tariffSHA256 };
            }

            case 'publicationReceipt':
                return { digest: PricePublicationReceipt.parse(chargyDocument(given(check.receipt, 'receipt'))).digest() };

            case 'customerConsentReceipt': {
                const r = CustomerConsentReceipt.parse(chargyDocument(given(check.receipt, 'receipt')));
                return { digest: r.digest(), ephemeralKeyId: r.consent.ephemeralKey.id, role: r.role, signer: r.signer };
            }

            case 'customerConsentVerification': {
                const current = trustOf(check.trust);
                const rawProof = chargyDocument(given(check.proof, 'proof'));
                const parsedProof = ChargingStationProof.parse(rawProof);
                const chargingStarted = time(request.chargingStarted);
                const evseId = given(request.evseId, 'EVSE');
                const opContext = historicalOperatorContext(
                    current,
                    parsedProof.roamingNetwork['operator'] ?? null,
                    chargingStarted,
                );
                const station = verifyChargingStation(opContext, rawProof, { evseId });
                const pol = policyOf(check.policy);
                const obj = (ref: DocumentRef | undefined, label: string): JSONObject | undefined => {
                    if (ref === undefined) return undefined;
                    const d = chargyDocument(ref);
                    if (!isObject(d)) throw new Error(`${label} is no JSON object`);
                    return d;
                };
                const tariff = obj(check.tariff, 'tariff');
                const priceStatement = obj(check.priceStatement, 'priceStatement');
                const offer = obj(check.offer, 'offer');
                const provider = obj(check.provider, 'provider');
                const verified = verifyCustomerConsentReceipt(chargyDocument(given(check.receipt, 'receipt')), station, {
                    evseId,
                    chargingStarted,
                    now: current.evaluatedAt,
                    ...(request.excludedKeyMaterial === undefined ? {} : { excludedKeyMaterial: request.excludedKeyMaterial }),
                    ...(request.chargingMode === undefined ? {} : { chargingMode: request.chargingMode }),
                    ...(tariff === undefined ? {} : { tariff }),
                    ...(priceStatement === undefined ? {} : { statement: priceStatement }),
                    ...(offer === undefined ? {} : { offer }),
                    ...(request.providerId === undefined ? {} : { providerId: request.providerId }),
                    ...(provider === undefined ? {} : { provider }),
                    ...(pol.revocations === undefined ? {} : { revocations: pol.revocations }),
                    ...(pol.consentPolicy === undefined ? {} : { policy: pol.consentPolicy }),
                });
                says.push(verified.detail);
                return {
                    status: verified.status,
                    customerIdentity: verified.customerIdentity,
                    driverOrigin: verified.driverOrigin,
                    role: verified.role ?? null,
                    signer: verified.signer ?? null,
                    ephemeralKeyThumbprint: verified.ephemeralKeyThumbprint ?? null,
                    receiptDigest: verified.receiptDigest ?? null,
                };
            }

            default:
                throw new Error(
                    `A verifier vector of the kind '${String(kind)}' is not known to these tests: the vector files are newer than the tests!`,
                );
        }
    }

    for (const vector of verifier.vectors.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            if (vector.expected === 'accepted') {
                if (deviates(vector)) {
                    // Pinned: the known deviation still holds - another result, or refused.
                    let taken: JSONObject;
                    try {
                        taken = results(vector.kind, vector);
                    } catch {
                        return;
                    }
                    expect(taken).not.toEqual(vector.result);
                    return;
                }

                const says: string[] = [];
                expect(results(vector.kind, vector, says)).toEqual(vector.result);

                // Why the price or the consent does not hold, where the vector names it: many causes give one verdict.
                if (vector.diagnosis !== undefined) expect(says.join('\n')).toContain(vector.diagnosis);

                return;
            }

            // The control: the same check, of what the vector is about given otherwise, taken.
            results(vector.kind, given(vector.control, 'control'));

            if (deviates(vector)) results(vector.kind, vector);
            else if (vector.reason === undefined) expect(() => results(vector.kind, vector)).toThrow();
            else expect(() => results(vector.kind, vector)).toThrow(vector.reason);
        });
});

describe('Golden vectors: deterministic session cost calculation (14.8, wwcp-poi-tariff-calculation/v1)', () => {
    const normalizeCost = (cost: ChargingSessionCost): JSONObject => ({
        currency: cost.currency,
        totalEnergyKWh: writeDecimal(cost.totalEnergyKWh),
        chargingDurationSeconds: writeDecimal(cost.chargingDurationSeconds),
        parkingDurationSeconds: writeDecimal(cost.parkingDurationSeconds),
        reservationDurationSeconds: writeDecimal(cost.reservationDurationSeconds),
        subtotalExcludingVAT: writeDecimal(cost.subtotalExcludingVAT),
        ...(cost.subtotalIncludingVAT === undefined ? {} : { subtotalIncludingVAT: writeDecimal(cost.subtotalIncludingVAT) }),
        minPriceApplied: cost.minPriceApplied,
        maxPriceApplied: cost.maxPriceApplied,
        totalExcludingVAT: writeAmount(cost.totalExcludingVAT, cost.currency),
        ...(cost.totalIncludingVAT === undefined || cost.totalVAT === undefined
            ? {}
            : {
                  totalIncludingVAT: writeAmount(cost.totalIncludingVAT, cost.currency),
                  totalVAT: writeAmount(cost.totalVAT, cost.currency),
              }),
        lines: cost.lines.map(line => ({
            source: line.source,
            elementIndex: line.elementIndex,
            dimension: line.dimension,
            rawQuantity: writeDecimal(line.rawQuantity),
            billedQuantity: writeDecimal(line.billedQuantity),
            ...(line.stepSize === undefined ? {} : { stepSize: writeDecimal(line.stepSize) }),
            unitPrice: writeDecimal(line.unitPrice),
            ...(line.vatPercent === undefined ? {} : { vatPercent: writeDecimal(line.vatPercent) }),
            netAmount: writeDecimal(line.netAmount),
            ...(line.grossAmount === undefined ? {} : { grossAmount: writeDecimal(line.grossAmount) }),
        })),
    });

    for (const vector of tariffs.vectors.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): ChargingSessionCost => calculateChargingSessionCostFromJSON(parseJSON(vector.request));

            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }

            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                calculateChargingSessionCostFromJSON(parseJSON(vector.control ?? '{}'));
                expect(run).toThrow(vector.reason ?? '');
                return;
            }

            expect(normalizeCost(run())).toEqual(vector.result);
        });
});

describe('Golden vectors: operational status statements and AFIR availability (12.6, 14.11)', () => {
    const runStatementCase = (c: StatusStatementCase): JSONObject => {
        const keys = c.signingKeys.map(text => POIPublicKey.parse(parseJSON(text)));
        const parsed = StatusStatement.parse(parseJSON(c.statement));
        parsed.verify(c.roamingNetworkId, c.operatorId, keys);
        return {
            digest: parsed.digestHex(),
            entityType: parsed.entityType,
            entityId: parsed.entityId,
            sequence: parsed.sequence,
            status: parsed.status,
            ...(parsed.adminStatus === undefined ? {} : { adminStatus: parsed.adminStatus }),
            usable: parsed.isUsable,
            ...(parsed.reservation === undefined
                ? {}
                : {
                      reservationId: parsed.reservation.reservationId,
                      ...(parsed.reservation.expiresAt === undefined
                          ? {}
                          : { expiresAt: toTimestamp(parsed.reservation.expiresAt) }),
                      ...(parsed.reservation.eMobilityProviderId === undefined
                          ? {}
                          : { eMobilityProviderId: parsed.reservation.eMobilityProviderId }),
                      ...(parsed.reservation.holderCommitment === undefined
                          ? {}
                          : { holderCommitment: parsed.reservation.holderCommitment }),
                  }),
        };
    };

    const runPointInTimeCase = (c: StatusPointInTimeCase): JSONObject[] => {
        const anchor = TrustAnchor.fromJSON(parseJSON(c.trustAnchor));
        const station = verifyChargingStation(anchor, parseJSON(c.stationProof), {
            evseId: c.evseId,
            at: c.stationVerifiedAt,
        });
        const verified = verifyStatusStatements(station, parseJSON(c.statements), { at: c.at });
        return [...verified.entries()]
            .sort(([a], [b]) => ordinal(a, b))
            .map(([key, item]) => ({
                key,
                entityType: item.statement.entityType,
                entityId: item.statement.entityId,
                sequence: item.statement.sequence,
                status: item.statement.status,
                ...(item.statement.adminStatus === undefined ? {} : { adminStatus: item.statement.adminStatus }),
                usable: item.statement.isUsable,
                validFrom: toTimestamp(item.statement.validFrom),
                ...(item.statement.validUntil === undefined ? {} : { validUntil: toTimestamp(item.statement.validUntil) }),
                digest: item.digest,
                ...(item.statement.reservation === undefined ? {} : { reservationId: item.statement.reservation.reservationId }),
            }));
    };

    const runAvailabilityCase = (c: StatusAvailabilityCase): JSONObject => {
        const anchor = TrustAnchor.fromJSON(parseJSON(c.trustAnchor));
        const station = verifyChargingStation(anchor, parseJSON(c.stationProof), {
            evseId: c.evseId,
            at: c.stationVerifiedAt,
        });
        const policy: StatusAvailabilityPolicy | undefined =
            c.policy === undefined
                ? undefined
                : {
                      ...(c.policy.minimumAvailabilityBasisPoints === undefined
                          ? {}
                          : { minimumAvailabilityBasisPoints: c.policy.minimumAvailabilityBasisPoints }),
                      ...(c.policy.requireCompleteCoverage === undefined
                          ? {}
                          : { requireCompleteCoverage: c.policy.requireCompleteCoverage }),
                      ...(c.policy.requireCheckpoints === undefined ? {} : { requireCheckpoints: c.policy.requireCheckpoints }),
                      ...(c.policy.requiredWitnesses === undefined ? {} : { requiredWitnesses: c.policy.requiredWitnesses }),
                      ...(c.policy.witnesses === undefined
                          ? {}
                          : {
                                witnesses: c.policy.witnesses.map(w => ({
                                    witness: w.id,
                                    key: POIPublicKey.parse(parseJSON(w.publicKey)),
                                })),
                            }),
                      ...(c.policy.revocations === undefined ? {} : { revocations: c.policy.revocations }),
                  };
        const avail = verifyStatusAvailability({
            station,
            entityType: c.entityType,
            entityId: c.entityId,
            windowStart: c.windowStart,
            windowEnd: c.windowEnd,
            statements: parseJSON(c.statements),
            ...(c.checkpoints === undefined ? {} : { checkpoints: parseJSON(c.checkpoints) }),
            ...(c.proofs === undefined ? {} : { proofs: parseJSON(c.proofs) }),
            ...(policy === undefined ? {} : { policy }),
        });
        return {
            entityType: avail.entityType,
            entityId: avail.entityId,
            windowStart: avail.windowStart,
            windowEnd: avail.windowEnd,
            totalMs: avail.totalMs,
            upMs: avail.upMs,
            downMs: avail.downMs,
            unknownMs: avail.unknownMs,
            availabilityBasisPoints: avail.availabilityBasisPoints,
            meetsTarget: avail.meetsTarget,
            checkpointAnchored: avail.checkpointIds.length > 0,
            checkpointIds: [...avail.checkpointIds],
            witnessedBy: [...avail.witnessedBy],
            timeline: avail.timeline.map(seg => ({
                from: seg.from,
                until: seg.until,
                durationMs: seg.durationMs,
                classification: seg.classification,
                ...(seg.status === undefined ? {} : { status: seg.status }),
                ...(seg.adminStatus === undefined ? {} : { adminStatus: seg.adminStatus }),
                ...(seg.statementDigest === undefined ? {} : { statementDigest: seg.statementDigest }),
            })),
        };
    };

    for (const vector of status.statements.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runStatementCase(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runStatementCase(vector.control);
                expect(run).toThrow(vector.reason ?? '');
                return;
            }
            expect(run()).toEqual(vector.result);
        });

    for (const vector of status.pointInTime.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject[] => runPointInTimeCase(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runPointInTimeCase(vector.control);
                expect(run).toThrow(vector.reason ?? '');
                return;
            }
            expect(run()).toEqual(vector.result);
        });

    for (const vector of status.availability.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runAvailabilityCase(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runAvailabilityCase(vector.control);
                expect(run).toThrow(vector.reason ?? '');
                return;
            }
            expect(run()).toEqual(vector.result);
        });
});

describe('Golden vectors: curator-signed trust and witness discovery lists and review-before-trust import (13.4)', () => {
    const verifyDiscoveryCase = (c: DiscoveryTrustListCase): VerifiedTrustList => {
        const curator = TrustListCuratorAnchor.parse(c.curator);
        const list = TrustList.parse(c.trustList);
        return verifyTrustList(list, curator, {
            at: required(c.at, 'The time a trust list is verified at'),
            ...(c.previous === undefined ? {} : { previous: c.previous }),
        });
    };

    const runTrustListCase = (c: DiscoveryTrustListCase): JSONObject => {
        const verified = verifyDiscoveryCase(c);

        const networkPolicyIds: JSONObject = {};
        for (const net of verified.list.networks) networkPolicyIds[net.trustAnchor.id] = net.policyId;

        const witnessFingerprints: JSONObject = {};
        for (const wit of verified.list.witnesses) witnessFingerprints[wit.id] = wit.fingerprint;

        return {
            issuerId: verified.list.issuer.id,
            sequence: verified.list.sequence,
            listDigest: verified.listDigest,
            curatorFingerprint: verified.curatorFingerprint,
            requiredConsensus: verified.requiredConsensus,
            signedByHolderIndices: [...verified.signedByHolderIndices],
            networkIds: verified.list.networks.map(n => n.trustAnchor.id),
            networkPolicyIds,
            witnessIds: verified.list.witnesses.map(w => w.id),
            witnessFingerprints,
        };
    };

    const runReviewCase = (c: DiscoveryReviewCase): JSONObject => {
        const verified = verifyDiscoveryCase(c);
        const localAnchors = (c.localAnchors ?? []).map(text => TrustAnchor.fromJSON(parseJSON(text)));
        const review = reviewTrustList(verified, {
            localAnchors,
            ...(c.localWitnesses === undefined ? {} : { localWitnesses: c.localWitnesses }),
        });
        const selection = applyTrustListSelection(review, c.selection ?? {});

        const networkDiffs: JSONObject = {};
        for (const n of review.networks) networkDiffs[n.roamingNetworkId] = n.diffStatus;

        const witnessDiffs: JSONObject = {};
        for (const w of review.witnesses) witnessDiffs[w.witnessId] = w.diffStatus;

        const pubWitnessCountRnDe = selection.witnesses.filter(
            w => w.networks.includes('rn-de') && w.publicationKeys.length > 0,
        ).length;

        const result: JSONObject = {
            listDigest: review.listDigest,
            curatorFingerprint: review.curatorFingerprint,
            networkDiffs,
            witnessDiffs,
            importedNetworkIds: [...selection.trustAnchors.keys()].sort(ordinal),
            importedWitnessIds: selection.witnesses.map(w => w.id).sort(ordinal),
            checkpointWitnessCountRnDe: selection.checkpointWitnessesFor('rn-de').length,
        };

        if (pubWitnessCountRnDe >= 2) {
            const policy = selection.publicationPolicyFor('rn-de', 2);
            result['publicationPolicyRnDe'] = {
                requiredOrganizations: policy.requiredOrganizations,
                witnessIds: policy.witnesses.map(w => w.id).sort(ordinal),
            };
        }

        return result;
    };

    for (const vector of discovery.trustLists.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runTrustListCase(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runTrustListCase(vector.control);
                expect(run).toThrow(vector.reason ?? '');
                return;
            }
            expect(run()).toEqual(vector.result);
        });

    for (const vector of discovery.reviews.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runReviewCase(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runReviewCase(vector.control);
                expect(run).toThrow(vector.reason ?? '');
                return;
            }
            expect(run()).toEqual(vector.result);
        });
});

describe('Golden vectors: absence proofs, GDPR archive redaction, PQ evidence records & epoch recovery (poi-lifecycle.json)', () => {
    function parseLifecycleETag(text: string): ETag {
        const parts = text.split(':');
        if (parts.length !== 4 || parts[2] !== 'hex' || !isHashAlgorithm(parts[1]))
            throw new Error(`Invalid ETag text '${text}'`);
        return {
            format: parts[0] as ETagFormat,
            algorithm: parts[1],
            digest: fromHex(parts[3] ?? '', true),
        };
    }

    function runAbsenceVector(c: LifecycleAbsenceCase): JSONObject {
        const proof = parseJSON(c.proof);
        const query = {
            ...(c.path === undefined ? {} : { path: c.path }),
            childArray: c.childArray,
            targetIds: c.targetIds,
        };
        const verified =
            c.expectedETag !== undefined
                ? verifyAbsenceProofAgainstETag(c.roamingNetworkId, parseLifecycleETag(c.expectedETag), proof, query)
                : verifyAbsenceProof(
                      TrustAnchor.fromJSON(parseJSON(c.trustAnchor ?? '')),
                      proof,
                      query,
                      c.at === undefined ? {} : { at: c.at },
                  );
        return {
            trustSource: verified.trustSource,
            ...(verified.absentAncestor === undefined
                ? {}
                : {
                      absentAncestor: {
                          stepIndex: verified.absentAncestor.stepIndex,
                          childArray: verified.absentAncestor.childArray,
                          absentId: verified.absentAncestor.absentId,
                          proofForm: verified.absentAncestor.proofForm,
                      },
                  }),
            resolutions: verified.resolutions.map(r => ({
                targetId: r.targetId,
                proofForm: r.proofForm,
                arraySize: r.arraySize,
                ...(r.lowerBound === undefined ? {} : { lowerBoundId: r.lowerBound.id }),
                ...(r.upperBound === undefined ? {} : { upperBoundId: r.upperBound.id }),
            })),
        };
    }

    function runArchiveVector(c: LifecycleArchiveCase, redactedStatements?: string): JSONObject {
        let segment = parseJSON(c.segment);
        if (c.redactTargets !== undefined) {
            const redacted = redactArchiveSegment(segment, c.redactTargets, c.erasedAt ?? '', c.reasonText);
            const baseText = canonicalJSON(redacted['base'] ?? null);
            for (const t of c.redactTargets) {
                if (baseText.includes(t.entityId)) throw new Error(`Redacted base still contains erased entity '${t.entityId}'!`);
            }
            segment = redacted;

            if (redactedStatements !== undefined)
                expect(
                    canonicalJSON({
                        checkpointPriceStatements: redacted['checkpointPriceStatements'] ?? null,
                        checkpointStatusStatements: redacted['checkpointStatusStatements'] ?? null,
                    }),
                ).toBe(redactedStatements);
        } else if (redactedStatements !== undefined) throw new Error('Only a redaction gives redacted statements');
        const verified = verifyArchiveSegment(
            segment,
            (c.checkpoints ?? []).map(cp => parseJSON(cp)),
        );
        return {
            segmentNumber: verified.segmentNumber,
            baseRedacted: verified.baseRedacted,
            redactedCommitIds: [...verified.redactedCommitIds],
            verifiedCheckpointIds: [...verified.verifiedCheckpointIds],
            archivedPriceCheckpointCount: verified.archivedPriceCheckpointCount,
            archivedStatusCheckpointCount: verified.archivedStatusCheckpointCount,
        };
    }

    function runEvidenceVector(c: LifecycleEvidenceCase): JSONObject {
        const anchor = TrustAnchor.fromJSON(parseJSON(c.trustAnchor));
        const opJson = parseJSON(c.operator);
        const parsedOp = RoamingNetworkOperator.parse(opJson, anchor.id);
        if (parsedOp.keyStatement === undefined) throw new Error('Missing operator keyStatement!');

        const trustCtx = TrustContext.create(anchor, KeyStatement.parse(parsedOp.keyStatement.json), {
            trustedIdentityKeyIds: anchor.keys,
            otherIdentityKeys: parsedOp.identityKeys,
            ...(c.at === undefined ? {} : { at: Date.parse(c.at) }),
        });

        const verified = verifyCheckpointEvidenceRecord(
            trustCtx,
            parseJSON(c.record),
            c.checkpoints.map(cp => parseJSON(cp)),
            {
                ...(c.targetOperator === false ? {} : { operator: opJson }),
                ...(c.previousRecord === undefined ? {} : { previousRecord: parseJSON(c.previousRecord) }),
                policy: {
                    requireOperatorQuorum: c.requireOperatorQuorum ?? true,
                    witnesses: (c.witnesses ?? []).map(w => ({ witness: w.witness, key: POIPublicKey.parse(parseJSON(w.key)) })),
                    requiredWitnesses: c.requiredWitnesses ?? 0,
                    ...(c.at === undefined ? {} : { at: c.at }),
                    ...(c.revocations === undefined ? {} : { revocations: c.revocations }),
                    ...(c.acceptedAlgorithms === undefined ? {} : { acceptedAlgorithms: c.acceptedAlgorithms }),
                },
            },
        );

        return {
            recordDigest: verified.recordDigest,
            sequence: verified.record.sequence,
            signedByHoldersCount: verified.signedByHolders.length,
            witnessedBy: [...verified.witnessedBy],
            verifiedCheckpointIds: [...verified.verifiedCheckpointIds],
        };
    }

    function runRecoveryVector(c: LifecycleRecoveryCase): JSONObject {
        const oldAnchor = TrustAnchor.fromJSON(parseJSON(c.oldAnchor));
        const verified = verifyEpochRecovery(
            oldAnchor,
            parseJSON(c.recovery),
            parseJSON(c.anchorCheckpoint),
            {
                witnesses: c.witnesses.map(w => ({
                    witness: w.witness,
                    key: POIPublicKey.parse(parseJSON(w.key)),
                    ...(w.organization === undefined ? {} : { organization: w.organization }),
                })),
                oldIdentityKeys: c.oldIdentityKeys.map(k => POIPublicKey.parse(parseJSON(k))),
                requiredAnchorWitnesses: c.requiredAnchorWitnesses,
                requiredRecoveryWitnesses: c.requiredRecoveryWitnesses,
                requiredSurvivingHolders: c.requiredSurvivingHolders,
                ...(c.allowZeroSurvivingHolders === undefined ? {} : { allowZeroSurvivingHolders: c.allowZeroSurvivingHolders }),
                at: required(c.at, 'The time an epoch recovery is verified at'),
            },
            {
                ...(c.anchorVersion === undefined ? {} : { anchorVersion: parseJSON(c.anchorVersion) }),
                ...(c.recoveryVersion === undefined ? {} : { recoveryVersion: parseJSON(c.recoveryVersion) }),
            },
        );

        return {
            recoveryDigest: verified.recoveryDigest,
            oldPolicyId: verified.oldPolicyId,
            newPolicyId: verified.newPolicyId,
            newEpoch: verified.newEpoch.number,
            anchorWitnesses: [...verified.anchorWitnesses],
            signedBySurvivingHolderIds: [...verified.signedBySurvivingHolderIds],
            signedByWitnesses: [...verified.signedByWitnesses],
        };
    }

    const iso = (time: number): string => new Date(time).toISOString();
    const sorted = (names: readonly string[]): string[] => [...names].sort(ordinal);

    /** The trust context of a vector: its trust anchor, the key statement of its operator, at its time. */
    function trustContextOf(c: { readonly trustAnchor: string; readonly operator: string; readonly at: string }): {
        trustCtx: TrustContext;
        opJson: JSONObject;
    } {
        const anchor = TrustAnchor.fromJSON(parseJSON(c.trustAnchor));
        const opJson = parseJSONObject(c.operator);
        const parsedOp = RoamingNetworkOperator.parse(opJson, anchor.id);
        if (parsedOp.keyStatement === undefined) throw new Error('Missing operator keyStatement!');
        const trustCtx = TrustContext.create(anchor, KeyStatement.parse(parsedOp.keyStatement.json), {
            trustedIdentityKeyIds: anchor.keys,
            otherIdentityKeys: parsedOp.identityKeys,
            at: Date.parse(c.at),
        });
        return { trustCtx, opJson };
    }

    const witnessesOf = (witnesses: readonly WitnessText[] | undefined): NonNullable<EvidenceChainPolicy['witnesses']> =>
        (witnesses ?? []).map(w => ({ witness: w.witness, key: POIPublicKey.parse(parseJSON(w.key)) }));
    const revocationsOf = (revocations: readonly RevocationText[] | undefined): Pick<EvidenceChainPolicy, 'revocations'> =>
        revocations === undefined
            ? {}
            : { revocations: revocations.map(r => ({ keyId: r.keyId, invalidFrom: Date.parse(r.invalidFrom) })) };
    const lifetimeOf = (rule: LifetimeText): AlgorithmLifetime => ({
        from: Date.parse(rule.from),
        until: Date.parse(rule.until),
        renewBefore: Date.parse(rule.renewBefore),
    });

    function runChainVector(c: LifecycleChainCase): JSONObject {
        const { trustCtx, opJson } = trustContextOf(c);
        const policy: EvidenceChainPolicy = {
            version: c.policy.version,
            hashes: Object.fromEntries(Object.entries(c.policy.hashes).map(([name, rule]) => [name, lifetimeOf(rule)])),
            signatures: Object.fromEntries(
                Object.entries(c.policy.signatures).map(([name, rule]) => [
                    name,
                    { ...lifetimeOf(rule), minPublicKeyBytes: rule.minPublicKeyBytes },
                ]),
            ),
            recordAlgorithms: [...c.policy.recordAlgorithms],
            ...(c.policy.witnesses === undefined ? {} : { witnesses: witnessesOf(c.policy.witnesses) }),
            ...(c.policy.requiredWitnesses === undefined ? {} : { requiredWitnesses: c.policy.requiredWitnesses }),
            ...revocationsOf(c.policy.revocations),
        } as EvidenceChainPolicy;

        const verified = verifyCheckpointEvidenceChain(
            trustCtx,
            c.checkpoints.map(text => ({ checkpoint: parseJSON(text), operator: opJson })),
            c.chain.map(text => ({ record: parseJSON(text), operator: opJson })),
            c.observations.map(o => ({ observedAt: Date.parse(o.observedAt), fullRecordSHA512: o.fullRecordSHA512 })),
            policy,
        );

        const decision = (d: {
            hashAlgorithm: string;
            protectedThrough: number;
            holders: readonly string[];
            witnesses: readonly string[];
            signatures: readonly EvidenceSignatureDecision[];
        }): JSONObject => ({
            hashAlgorithm: d.hashAlgorithm,
            protectedThrough: iso(d.protectedThrough),
            holders: sorted(d.holders),
            witnesses: sorted(d.witnesses),
            signatures: d.signatures.map(s => ({
                algorithm: s.algorithm,
                keyId: s.keyId,
                signedAt: iso(s.signedAt),
                publicKeyBytes: s.publicKeyBytes,
                result: s.result,
            })),
        });

        return {
            policyVersion: verified.policyVersion,
            evaluatedAt: iso(verified.evaluatedAt),
            checkpoints: verified.checkpoints.map(cp => ({ checkpointId: cp.checkpointId, ...decision(cp) })),
            records: verified.records.map(r => ({
                sequence: r.sequence,
                recordDigest: r.recordDigest,
                observedAt: iso(r.observedAt),
                fullRecordSHA512: r.fullRecordSHA512,
                ...decision(r),
            })),
        };
    }

    function runTrustedArchiveVector(c: LifecycleTrustedArchiveCase): JSONObject {
        const { trustCtx, opJson } = trustContextOf(c);
        const verified = verifyTrustedArchiveSegment(
            trustCtx,
            parseJSON(c.segment),
            c.evidence.map(text => ({ checkpoint: parseJSON(text), operator: opJson })),
            { witnesses: witnessesOf(c.witnesses), requiredWitnesses: c.requiredWitnesses, ...revocationsOf(c.revocations) },
        );

        const coverage = (v: ArchiveVerificationCoverage): JSONObject => ({
            supplied: v.supplied,
            parsed: v.parsed,
            integrityVerified: v.integrityVerified,
            authorityVerified: v.authorityVerified,
            missingCheckpointIds: [...v.missingCheckpointIds],
        });

        return {
            segmentNumber: verified.segmentNumber,
            baseRedacted: verified.baseRedacted,
            redactedCommitIds: [...verified.redactedCommitIds],
            verifiedCheckpointIds: [...verified.verifiedCheckpointIds],
            archivedPriceCheckpointCount: verified.archivedPriceCheckpointCount,
            archivedStatusCheckpointCount: verified.archivedStatusCheckpointCount,
            priceCoverage: coverage(verified.priceCoverage),
            statusCoverage: coverage(verified.statusCoverage),
            uncoveredCommitIds: [...verified.uncoveredCommitIds],
            authorities: verified.authorities.map(a => ({
                checkpointId: a.checkpointId,
                signedBy: sorted(a.signedBy),
                witnessedBy: sorted(a.witnessedBy),
            })),
        };
    }

    const reasonRe = (reason: string | undefined): RegExp =>
        new RegExp((reason ?? '').replace(/[.*+?^${}()|[\]\\]/gu, '\\$&'), 'iu');

    for (const vector of lifecycle.absenceProofs.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runAbsenceVector(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runAbsenceVector(vector.control);
                expect(run).toThrow(reasonRe(vector.reason));
                return;
            }
            expect(run()).toEqual(vector.result);
        });

    for (const vector of lifecycle.archiveSegments.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runArchiveVector(vector, vector.redactedStatements);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runArchiveVector(vector.control);
                expect(run).toThrow(reasonRe(vector.reason));
                return;
            }
            expect(run()).toEqual(vector.result);
        });

    for (const vector of lifecycle.evidenceRecords.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runEvidenceVector(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runEvidenceVector(vector.control);
                expect(run).toThrow(reasonRe(vector.reason));
                return;
            }
            expect(run()).toEqual(vector.result);
        });

    for (const vector of lifecycle.evidenceChains.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runChainVector(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runChainVector(vector.control);
                expect(run).toThrow(reasonRe(vector.reason));
                return;
            }
            expect(run()).toEqual(vector.result);
        });

    for (const vector of lifecycle.trustedArchiveSegments.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runTrustedArchiveVector(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runTrustedArchiveVector(vector.control);
                expect(run).toThrow(reasonRe(vector.reason));
                return;
            }
            expect(run()).toEqual(vector.result);
        });

    for (const vector of lifecycle.epochRecoveries.filter(applies))
        it(`${vector.id} (${vector.expected}): ${vector.description}`, () => {
            const run = (): JSONObject => runRecoveryVector(vector);
            if (deviates(vector)) {
                if (vector.expected === 'accepted') expect(run).toThrow();
                else run();
                return;
            }
            if (vector.expected === 'refused') {
                expect(vector.control).toBeDefined();
                if (vector.control !== undefined) runRecoveryVector(vector.control);
                expect(run).toThrow(reasonRe(vector.reason));
                return;
            }
            expect(run()).toEqual(vector.result);
        });
});
