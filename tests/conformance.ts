import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { parseJSON } from '../src/json/parse.ts';
import { clone, isArray, isObject, type JSONObject, type JSONValue } from '../src/json/value.ts';

// The golden vectors of WWCPPOIConformanceTests (https://github.com/OpenChargingCloud/WWCPPOIConformanceTests), vendored
// in tests/vectors: generated there, never edited here. That repository runs the very same files against the C#
// implementation of WWCP_POI as well, and its VendoredCopiesTests fail when the copies here drift. Refresh them there:
//
//     node tools/generate-test-vectors.mjs --mirror libs/WWCP_POI.TS/tests/vectors
//
// The frozen run they name (runs/<VECTORS_RUN> there, tests/at.ts) is vendored next to them, as tests/vectors/<VECTORS_RUN>.
// So are the fixtures of ChargyWebApp poi-verifier.json names (runs/chargy-fc513cd there, tests/vectors/chargy-fc513cd),
// and the documents the generator makes of them (test-vectors/chargy there, tests/vectors/chargy).

/** The name this library is known by within the vector files ("knownDeviations", "notApplicable"). */
export const IMPLEMENTATION_NAME = 'wwcp-poi.ts';

/** The capabilities this library provides ("requires" of vectors): it verifies, it does not sign. */
const CAPABILITIES: ReadonlySet<string> = new Set(['evidenceChain', 'trustedArchive', 'ptbCalibrationCertificate']);

/** Every capability the vector format knows: a vector requiring another one is newer than these tests. */
const KNOWN_CAPABILITIES: ReadonlySet<string> = new Set([
    'signing',
    'evidenceChain',
    'trustedArchive',
    'ptbCalibrationCertificate',
]);

const VECTORS = join(import.meta.dirname, 'vectors');

/**
 * What is worded otherwise by each implementation is named by implementation: of the `reasons` of a refusal this library's is
 * its `reason`, of the `diagnoses` of a price or a consent that does not hold its `diagnosis`.
 */
const load = (file: string): unknown =>
    JSON.parse(readFileSync(join(VECTORS, file), 'utf8'), (_key, value: unknown) => {
        if (typeof value !== 'object' || value === null || Array.isArray(value)) return value;

        let worded = value as Record<string, unknown>;

        for (const [many, one] of [
            ['reasons', 'reason'],
            ['diagnoses', 'diagnosis'],
        ] as const) {
            const words = worded[many];
            if (one in worded || typeof words !== 'object' || words === null) continue;
            if (!(IMPLEMENTATION_NAME in words)) throw new Error(`The ${many} of a vector of ${file} name none of this library!`);
            worded = { ...worded, [one]: (words as Record<string, unknown>)[IMPLEMENTATION_NAME] };
        }

        return worded;
    });

// ---- Who a vector applies to --------------------------------------------------------------------------------------

export interface Applicability {
    readonly knownDeviations?: readonly string[];
    /** Where WWCPPOIConformanceTests describes the deviation. */
    readonly deviation?: string;
    readonly notApplicable?: readonly string[];
    readonly requires?: readonly string[];
}

/** Whether this library is known to deviate from the vector: it is then held to its deviation, not the vector. */
export const deviates = (vector: Applicability): boolean => vector.knownDeviations?.includes(IMPLEMENTATION_NAME) ?? false;

/** Whether these tests run the vector: not when it requires what this library lacks, or does not apply to it. */
export function applies(vector: Applicability): boolean {
    const unknown = vector.requires?.find(capability => !KNOWN_CAPABILITIES.has(capability));

    if (unknown !== undefined)
        throw new Error(
            `A vector requires the capability '${unknown}', which these tests do not know: the vector files are newer than the tests!`,
        );

    return (
        (vector.requires ?? []).every(capability => CAPABILITIES.has(capability)) &&
        !(vector.notApplicable?.includes(IMPLEMENTATION_NAME) ?? false)
    );
}

// ---- The vector files ---------------------------------------------------------------------------------------------

interface Vector extends Applicability {
    readonly id: string;
    readonly description: string;
}

/**
 * A document of the frozen run: a file and a JSON pointer (RFC 6901) into it, "" for the whole file. A document the
 * generator makes names their directory next to the vector files, `documents` (e.g. "chargy", tests/vectors/chargy).
 */
export interface DocumentRef {
    readonly documents?: string;
    readonly file: string;
    readonly pointer: string;
}

export interface PublicKeyOf {
    readonly coseKey: string;
    readonly keyId: string;
}

export const canonical = load('poi-canonical-json.json') as {
    readonly vectors: ReadonlyArray<Vector & { input: string; expected: { canonical: string; cborHex?: string } }>;
    /** Every refusal names the `reason` both implementations give, a syntax error included; only one this library is
     *  known to take (knownDeviations) names none for it. */
    readonly invalidInputs: ReadonlyArray<Vector & { input: string; expectedError: string; reason: string }>;
    /** Bytes that are no UTF-8 (RFC 8259, 8.1), and a byte order mark: refused as a body is read. */
    readonly invalidUTF8Inputs: ReadonlyArray<Vector & { inputHex: string; expectedError: string; reason: string }>;
};

export const encodings = load('poi-encodings.json') as {
    readonly base64: ReadonlyArray<Vector & { text: string; hex: string }>;
    readonly base64Invalid: ReadonlyArray<Vector & { text: string }>;
    readonly base45: ReadonlyArray<Vector & { text: string; hex: string }>;
    readonly base45Invalid: ReadonlyArray<Vector & { text: string }>;
};

export const specification = load('poi-specification.json') as {
    readonly contents: ReadonlyArray<Vector & { content: string; eTags: string[] }>;
    readonly skeletons: ReadonlyArray<Vector & { skeleton: string; hashAlgorithm: string; digest: string }>;
    readonly commits: ReadonlyArray<Vector & { commit: unknown; content: string; hashAlgorithm: string; commitId: string }>;
    readonly keys: ReadonlyArray<Vector & PublicKeyOf>;
    readonly signatures: ReadonlyArray<
        Vector & PublicKeyOf & { algorithm: string; input: string; value: string; privateSeed?: string }
    >;
    readonly invalidSignatures: ReadonlyArray<Vector & PublicKeyOf & { algorithm: string; input: string; value: string }>;
    readonly priceStatements: ReadonlyArray<Vector & { statement: string; digest: string }>;
    readonly trustAnchors: ReadonlyArray<
        Vector & { json: string; qrCode: string; roamingNetworkId: string; urls: string[]; keys: string[]; minConsensus: number }
    >;
};

/** What a chain of key statements leads to: the holder of every identity key trusted then, or why it is refused. */
export interface KeyStatementChainOutcome {
    readonly expected: 'accepted' | 'refused';
    readonly at: string;
    readonly holderOf?: Readonly<Record<string, string>>;
    readonly reason?: string;
}

export interface OfferProofOutcome {
    readonly timeZone?: string;
    readonly regularTariffIds: string[];
    readonly providerPresent: boolean;
    readonly operatorCoveringOfferIds: string[];
    readonly operatorApplicableOfferIds: string[];
    readonly providerCoveringOfferIds: string[];
    readonly providerApplicableOfferId?: string;
    readonly applicableOfferIds: string[];
}

export const trust = load('poi-trust.json') as {
    readonly stationProofs: ReadonlyArray<
        Vector & {
            expected: 'accepted' | 'refused';
            trustAnchor: string;
            proof: string;
            at: string;
            evseId: string;
            root: string;
            reason?: string;
        }
    >;
    /** The key statements of an operator, the oldest first, as JSON text of `{ "keyStatements": [ … ] }`, against identity keys trusted per holder. */
    readonly keyStatementChains: ReadonlyArray<
        Vector &
            KeyStatementChainOutcome & {
                keyStatements: string;
                trustedHolders: string[][];
                minConsensus?: number;
                otherIdentityKeys?: string[];
            }
    >;
    readonly offerProofs: ReadonlyArray<
        Vector & {
            expected: 'accepted' | 'refused';
            reason?: string;
            trustAnchor: string;
            proof: string;
            control?: string;
            /** What the control is asked for, where that is what the vector is about. */
            controlQuery?: { readonly evseId: string; readonly eMobilityProviderId?: string };
            at: string;
            evseId: string;
            eMobilityProviderId?: string;
            root: string;
            result?: OfferProofOutcome;
        }
    >;
    /** Trust anchors by themselves (8.6): `json` the JSON text of one, `text` what is scanned, its QR code or its URL. */
    readonly trustAnchors: ReadonlyArray<
        Vector & {
            basis: string;
            expected: 'accepted' | 'refused';
            form: 'json' | 'text';
            trustAnchor: string;
            /** Of an accepted one: its canonical JSON and the text of its QR code. */
            json?: string;
            qrCode?: string;
            /** Of a refusal: a trust anchor of the same form, what the vector is about given otherwise, taken. */
            control?: string;
            reason?: string;
        }
    >;
};

/** A step of a replay: its document a file of the frozen run (poi-history.json), or one of its history (poi-histories.json). */
export type ReplayStep =
    | { readonly op: 'fromSnapshot'; readonly file?: string; readonly document?: string }
    | { readonly op: 'append'; readonly file?: string; readonly document?: string }
    | {
          readonly op: 'takeCheckpoint';
          readonly file?: string;
          readonly document?: string;
          readonly priceStatements?: string;
          readonly statusStatements?: string;
      }
    | { readonly op: 'startNextEpoch'; readonly genesisCommitId: string }
    | {
          readonly op: 'expectHead';
          readonly epoch: number;
          readonly revision: number;
          readonly commitId: string;
          readonly eTags?: string[];
      };

/** A step of a replay that takes a document. */
export type DocumentStep = Extract<ReplayStep, { readonly file?: string }>;

export const history = load('poi-history.json') as {
    readonly run: string;
    readonly versions: ReadonlyArray<Vector & DocumentRef & { roamingNetworkId: string; eTags: string[] }>;
    readonly commits: ReadonlyArray<
        Vector &
            DocumentRef & {
                commitId: string;
                roamingNetworkId: string;
                epoch: number;
                revision: number;
                hashAlgorithm: string;
                eTags: string[];
            }
    >;
    readonly checkpoints: ReadonlyArray<
        Vector &
            DocumentRef & {
                checkpointId: string;
                roamingNetworkId: string;
                epoch: number;
                sequence: number;
                revision: number;
                commitId: string;
                final: boolean;
            }
    >;
    readonly checkpointProofs: ReadonlyArray<
        Vector & DocumentRef & { checkpoint: DocumentRef; checkpointId: string; commitId: string }
    >;
    readonly priceStatements: ReadonlyArray<Vector & DocumentRef & { sequence: number; digest: string; previous?: string }>;
    readonly trustAnchors: ReadonlyArray<
        Vector & { file: string; roamingNetworkId: string; urls: string[]; keys: string[]; minConsensus: number; json: string }
    >;
    readonly stationProofs: ReadonlyArray<
        Vector &
            DocumentRef & {
                trustAnchor: string;
                at: string;
                commitId: string;
                revision: number;
                root: string;
                chargingStations: Array<{ chargingStationId: string | null; evseIds: string[] }>;
            }
    >;
    /** The key statements the run published (`file`), against a trust anchor of the run (`trustAnchor`, a file of it). */
    readonly keyStatementChains: ReadonlyArray<Vector & DocumentRef & KeyStatementChainOutcome & { trustAnchor: string }>;
    readonly replays: ReadonlyArray<Vector & { commitAndCheckpointSignatures: string; steps: ReplayStep[] }>;
};

export interface PatchOperation {
    readonly op: 'add' | 'replace' | 'remove';
    readonly path: string;
    readonly value?: unknown;
}

export type RefusalKind =
    | 'commit'
    | 'checkpoint'
    | 'version'
    | 'checkpointProof'
    | 'stationProof'
    | 'priceStatement'
    | 'entityPriceStatement'
    | 'checkpointPriceStatements'
    | 'trustAnchor';

export interface RefusalVector extends Vector {
    readonly kind: RefusalKind;
    readonly basis: string;
    readonly document?: DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly checkpoint?: DocumentRef;
    readonly trustAnchor?: string;
    readonly at?: string;
    readonly keysFrom?: DocumentRef;
    /** Of an entityPriceStatement: the proof of the station of the entity (a client), the snapshot of its version (a server). */
    readonly stationProof?: DocumentRef;
    readonly snapshot?: DocumentRef;
    /** Of a checkpointPriceStatements: the statements the checkpoint names, patched as the checkpoint is. */
    readonly priceStatements?: DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly text?: string;
    /** What the refusal names, as both implementations word it. */
    readonly reason?: string;
}

export const refusals = load('poi-refusals.json') as { readonly vectors: readonly RefusalVector[] };

/**
 * Histories WWCPPOIConformanceTests made and signed itself, their documents JSON text by name, and replays of them: one
 * `accepted` takes every step, one `refused` every step but the last, which it refuses, and takes `control` in its place.
 */
export interface HistoryReplayVector extends Vector {
    readonly basis: string;
    readonly history: string;
    readonly commitAndCheckpointSignatures: string;
    readonly expected: 'accepted' | 'refused';
    readonly steps: readonly ReplayStep[];
    /**
     * The roles every commit of the replay must be signed in, by a key the version it leads to lets sign in it
     * (SPECIFICATION.md 5.4, POI3-ISSUES.md S24): `requiredSignatureRoles` of the options of its history, where given.
     */
    readonly requiredSignatureRoles?: readonly string[];
    /** The document in place of the one of the last step, or the fields replacing those of the last step (12.3, 12.6). */
    readonly control?:
        string | { readonly document?: string; readonly priceStatements?: string; readonly statusStatements?: string };
    /** What the refusal names, as both implementations word it. */
    readonly reason?: string;
}

/** What a history is started from: a snapshot among the documents of a history, a trust anchor as JSON text, a time. */
export interface AnchoredSnapshotCase {
    readonly document: string;
    readonly trustAnchor: string;
    readonly at: string;
}

/**
 * A snapshot of another server a history starts from only anchored in the trust anchor (10.5): of the head, with the
 * attestations of its head, or of a checkpoint, with its signatures. One `refused` takes `control` in its place.
 */
export interface AnchoredSnapshotVector extends Vector, AnchoredSnapshotCase {
    readonly basis: string;
    readonly history: string;
    readonly snapshot: 'head' | 'checkpoint';
    readonly commitAndCheckpointSignatures: string;
    readonly expected: 'accepted' | 'refused';
    readonly control?: AnchoredSnapshotCase;
    /** What the refusal names, as both implementations word it. */
    readonly reason?: string;
}

/** What a head selection is made of: documents of its history, by name. */
export interface HeadSelectionCase {
    readonly root: string;
    readonly commits: readonly string[];
    readonly checkpoints?: readonly string[];
    readonly attestations?: string;
}

/** A head selection (5.3): one `accepted` chooses its `result`, one `refused` takes what its `control` gives otherwise. */
export interface HeadSelectionVector extends Vector, HeadSelectionCase {
    readonly basis: string;
    readonly history: string;
    readonly expected: 'accepted' | 'refused';
    readonly at: string;
    readonly control?: Partial<HeadSelectionCase>;
    /** What the refusal names, in the words of this library. */
    readonly reason?: string;
    readonly result?: {
        readonly headCommitId: string;
        readonly headRevision: number;
        readonly headQuorumAnchoredRevision: number | null;
        readonly tips: ReadonlyArray<{
            readonly commitId: string;
            readonly revision: number;
            readonly quorumAnchoredRevision: number | null;
        }>;
    };
}

export const histories = load('poi-histories.json') as {
    readonly histories: ReadonlyArray<{
        readonly id: string;
        readonly description: string;
        readonly documents: Readonly<Record<string, string>>;
    }>;
    readonly replays: readonly HistoryReplayVector[];
    readonly anchoredSnapshots: readonly AnchoredSnapshotVector[];
    readonly headSelections: readonly HeadSelectionVector[];
};

/** A document of a history of poi-histories.json, read as POI reads JSON. */
export function historyDocument(historyId: string, name: string | undefined): JSONValue {
    const text = histories.histories.find(item => item.id === historyId)?.documents[name ?? ''];

    if (text === undefined) throw new Error(`The history '${historyId}' has no document '${name ?? ''}'`);

    return parseJSON(text);
}

/**
 * A QI-Digital document: one of the run with a JSON patch applied, or JSON text where the text of a number matters; an XML
 * calibration certificate of the PTB a file of the run or a text, taken as it is given.
 */
export type QIDigitalDocumentRef =
    (DocumentRef & { readonly patch: readonly PatchOperation[] }) | { readonly text: string } | { readonly file: string };

/** A QI-Digital document and what its check takes besides it. */
export interface QIDigitalCase {
    readonly document: QIDigitalDocumentRef;
    /** verify, cover: the roaming network, QA of the run, patched. */
    readonly network?: DocumentRef & { readonly patch: readonly PatchOperation[] };
    /** verify: when. */
    readonly at?: string;
    /** certificate: the certificate of conformity the declaration of conformity is checked against. */
    readonly certificate?: DocumentRef & { readonly patch: readonly PatchOperation[] };
    /** cover: the EVSE whose energy meter, as the roaming network has it at runtime, the certificate covers. */
    readonly chargingStationOperatorId?: string;
    readonly evseId?: string;
}

/**
 * A QI-Digital document of example A14, checked as WWCP_POI checks it: `verify` against a roaming network at a time,
 * `certificate` a declaration of conformity against a certificate it names, `cover` a certificate of conformity covering
 * the energy meter of an EVSE. One `refused` takes `control` first.
 */
export interface QIDigitalVector extends Vector, QIDigitalCase {
    readonly basis: string;
    readonly kind: 'certificateOfConformity' | 'declarationOfConformity' | 'calibrationCertificate' | 'ptbCalibrationCertificate';
    readonly check: 'verify' | 'certificate' | 'cover';
    readonly expected: 'accepted' | 'refused';
    readonly control?: QIDigitalCase;
    /** What the refusal names, as both implementations word it. */
    readonly reason?: string;
}

export interface QIDigitalBundlePolicyCase {
    readonly requireTypeExamination?: boolean;
    readonly requireQualitySystemApproval?: boolean;
    readonly requireDeclarationOfConformity?: boolean;
    readonly requireCalibrationCertificate?: boolean;
    readonly requireCompleteDeclarationCertificates?: boolean;
    readonly requirePassingCalibration?: boolean;
    readonly requireNotDueForRecalibration?: boolean;
    readonly requireAccreditedCalibration?: boolean;
    readonly revokedKeyIds?: readonly string[];
}

export interface QIDigitalBundleResult {
    readonly trustSource: string;
    readonly complianceLevel: string;
    readonly targetItemType?: string;
    readonly targetItemId?: string;
    readonly validUntil?: string;
    readonly documentIds: readonly string[];
    readonly requiredBodyIds: readonly string[];
    readonly requiredLaboratoryIds?: readonly string[];
}

export interface QIDigitalBundleCase {
    readonly documents: readonly QIDigitalDocumentRef[];
    /** The XML calibration certificates of the PTB, each a file of the run or a text. */
    readonly xmlDocuments?: readonly QIDigitalDocumentRef[];
    readonly network?: DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly trustAnchor?: string;
    readonly stationProof?: string;
    readonly at: string;
    readonly chargingStationOperatorId?: string;
    readonly chargingStationId?: string;
    readonly evseId?: string;
    readonly meterSource?: 'evse-meter' | 'station-meter' | 'charging-station';
    readonly meterId?: string;
    readonly policy?: QIDigitalBundlePolicyCase;
}

export interface QIDigitalBundleVector extends Vector, QIDigitalBundleCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly result?: QIDigitalBundleResult;
    readonly control?: QIDigitalBundleCase;
    readonly reason?: string;
}

export const qiDigital = load('poi-qidigital.json') as {
    readonly run: string;
    readonly at: string;
    readonly vectors: readonly QIDigitalVector[];
    readonly bundles: readonly QIDigitalBundleVector[];
};

/** A QI-Digital document of a vector, read as POI reads JSON. */
export const qiDigitalDocument = (ref: QIDigitalDocumentRef): JSONValue =>
    'text' in ref ? parseJSON(ref.text) : 'patch' in ref ? patched(ref) : runDocument(ref.file);

/** The text of an XML calibration certificate of the PTB, as it is given: its digest is the one of its bytes. */
export const qiDigitalText = (ref: QIDigitalDocumentRef): string => ('text' in ref ? ref.text : runText(ref.file));

/** The gross rates of the simple profile of a charging tariff, decimals as texts without trailing zeros, each where the tariff has it. */
export interface EVTalerRatesGiven {
    readonly energyPerKWh?: string;
    readonly energyStepWh?: string;
    readonly timePerHour?: string;
    readonly timeStepSeconds?: string;
    readonly flatFee?: string;
}

/**
 * An amount of EV Taler (concepts/EVTaler.md of WWCP_POI, section 9 and open point 3; no part of SPECIFICATION.md):
 * `rates` the gross rates of the simple profile of a charging tariff, `step` what a step costs, rounded up to the minor
 * unit of the currency, `session` the price of a session, rounded to the nearest, half away from zero.
 */
export interface EVTalerVector extends Applicability {
    readonly id: string;
    readonly description: string;
    readonly basis: string;
    readonly check: 'rates' | 'step' | 'session';
    readonly currency: string;
    /** The charging tariff with the elements that price it, as JSON text: the text of its numbers matters. */
    readonly tariff: string;
    readonly expected: 'priced' | 'notPriced';
    /** rates, priced. */
    readonly rates?: EVTalerRatesGiven;
    /** step: what it covers, its decimals as texts. */
    readonly covers?: { readonly from: string; readonly to: string; readonly unit: string };
    /** session: its energy in kWh, a decimal as a text, and its duration. */
    readonly energy?: string;
    readonly durationMs?: number;
    /** step, session, priced: the amount, with the digits of the minor unit of the currency. */
    readonly price?: string;
    /** notPriced: why, as both implementations word it. */
    readonly reason?: string;
}

export interface EVTalerPayURIVector extends Applicability {
    readonly id: string;
    readonly description: string;
    readonly basis: string;
    readonly uri: string;
    readonly merchantBaseURL?: string;
    readonly expected: 'accepted' | 'refused';
    readonly parsed?: {
        readonly merchantBaseURL: string;
        readonly orderId: string;
        readonly sessionId?: string;
        readonly claimToken?: string;
    };
    readonly reason?: string;
}

export interface EVTalerStepDocVector extends Applicability {
    readonly id: string;
    readonly description: string;
    readonly basis: string;
    readonly document: DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly expected: 'accepted' | 'refused';
    readonly canonical?: string;
    readonly reason?: string;
}

export interface EVTalerSignedMeterValueVector extends Applicability {
    readonly id: string;
    readonly description: string;
    readonly basis: string;
    readonly evidenceFile: string;
    readonly trustAnchor: string;
    readonly at: string;
    readonly evseId: string;
    readonly document: DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly expected: 'accepted' | 'refused';
    readonly verified?: {
        readonly keyId: string;
        readonly signedBy: string;
        readonly meterSerialNumber: string;
        readonly timestamp: string;
        readonly energy: string;
    };
    readonly reason?: string;
}

export interface EVTalerContractTermsVector extends Applicability {
    readonly id: string;
    readonly description: string;
    readonly basis: string;
    readonly evidenceFile: string;
    readonly trustAnchor: string;
    readonly at: string;
    readonly evseId: string;
    readonly stepIndex: number;
    readonly payURI?: string;
    readonly document: DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly expected: 'accepted' | 'refused';
    readonly verified?: {
        readonly orderId: string;
        readonly currency: string;
        readonly amount: string;
        readonly amountCheck: string;
        readonly stepPrice: string;
        readonly flatFee?: string;
        readonly reserve?: string;
        readonly startEnergy?: string;
    };
    readonly reason?: string;
}

export interface EVTalerSettlementVector extends Applicability {
    readonly id: string;
    readonly description: string;
    readonly basis: string;
    readonly evidenceFile: string;
    readonly trustAnchor: string;
    readonly at: string;
    readonly evseId: string;
    readonly stepCount: number;
    readonly document: DocumentRef & { readonly patch: readonly PatchOperation[] };
    readonly expected: 'accepted' | 'refused';
    readonly verified?: {
        readonly energy: string;
        readonly computedPrice: string;
        readonly priceCheck: string;
        readonly paid: string;
        readonly refunded: string;
        readonly startEnergy: string;
        readonly endEnergy: string;
    };
    readonly reason?: string;
}

export const evTaler = load('poi-evtaler.json') as {
    readonly run: string;
    readonly vectors: readonly EVTalerVector[];
    readonly payURIs: readonly EVTalerPayURIVector[];
    readonly steps: readonly EVTalerStepDocVector[];
    readonly signedMeterValues: readonly EVTalerSignedMeterValueVector[];
    readonly contractTerms: readonly EVTalerContractTermsVector[];
    readonly settlements: readonly EVTalerSettlementVector[];
};

// ---- Documents of the frozen run ----------------------------------------------------------------------------------

/** The vendored run: next to the vector files, by its name. */
const RUN = join(VECTORS, history.run.split('/').pop() ?? history.run);

/** A file of the run as text. */
export const runText = (file: string): string => readFileSync(join(RUN, file), 'utf8');

function tokens(pointer: string): string[] {
    return pointer === ''
        ? []
        : pointer
              .slice(1)
              .split('/')
              .map(token => token.replaceAll('~1', '/').replaceAll('~0', '~'));
}

function step(value: JSONValue, token: string, where: string): JSONValue {
    const next = isArray(value) ? value[Number(token)] : isObject(value) ? value[token] : undefined;
    if (next === undefined) throw new Error(`${where}: the pointer names nothing at '${token}'`);
    return next;
}

/** A document of the run, read as POI reads JSON: a copy of its own. */
export function runDocument(ref: DocumentRef | string): JSONValue {
    const { file, pointer } = typeof ref === 'string' ? { file: ref, pointer: '' } : ref;
    return clone(tokens(pointer).reduce((value, token) => step(value, token, file), parseJSON(runText(file))));
}

/** A document of the run with a JSON patch (RFC 6902: add, replace, remove) applied, its values read as POI reads JSON. */
export function patched(ref: DocumentRef & { readonly patch: readonly PatchOperation[] }): JSONValue {
    const document = runDocument(ref);

    for (const operation of ref.patch) {
        const path = tokens(operation.path);
        const last = path.pop();

        if (last === undefined) throw new Error('No vector patches a whole document');

        const parent = path.reduce((value, token) => step(value, token, ref.file), document);
        const value = parseJSON(JSON.stringify(operation.value ?? null));

        if (isArray(parent)) {
            const index = last === '-' ? parent.length : Number(last);
            if (operation.op === 'remove') parent.splice(index, 1);
            else if (operation.op === 'add') parent.splice(index, 0, value);
            else parent[index] = value;
        } else if (isObject(parent)) {
            if (operation.op === 'remove') Reflect.deleteProperty(parent, last);
            else parent[last] = value;
        } else throw new Error(`${ref.file}: the patch path '${operation.path}' names no container`);
    }

    return document;
}

// ---- poi-verifier.json: the verifier extensions, of the fixtures of ChargyWebApp ----------------------------------

/** The local trust a verification starts from: every identity key of the trust anchor, at a time. */
export interface TrustCase {
    /** The QR code of the trust anchor. */
    readonly anchor: DocumentRef;
    /** The key statement of the roaming network operator. */
    readonly keyStatement: DocumentRef;
    readonly at: string;
    /** A context of now, or a historical one of a key statement saved before (HistoricalTrustContext). */
    readonly context: 'current' | 'historical';
    /** The clock of the operation a historical context bounds to 60 s from `at`: `at` where not given. */
    readonly clock?: string;
}

export interface VerifierRequest {
    readonly evseId?: string;
    readonly meterSerialNumber?: string;
    readonly meterId?: string;
    readonly keyId?: string;
    readonly keyFormat?: 'spki-der' | 'cose-key';
    readonly meterSource?: 'evse-meter' | 'station-meter' | 'charging-station';
    readonly signatureMethod?: string;
    readonly trustedCertificates?: readonly string[];
    readonly requireCertificateChain?: boolean;
    readonly acceptedCertificateAlgorithms?: readonly string[];
    readonly measurementTimes?: readonly string[];
    readonly chargingStarted?: string;
    readonly startDocumentSHA256?: string;
    readonly chargingMode?: string;
    readonly providerId?: string;
    readonly operatorId?: string;
    readonly at?: string;
    /** Of a customer consent: the thumbprints of further keys a customer can not sign with. */
    readonly excludedKeyMaterial?: readonly string[];
}

export interface VerifierPolicy {
    readonly witnesses?: DocumentRef;
    readonly requiredWitnesses?: number;
    readonly requirePublication?: boolean;
    readonly publicationPolicy?: DocumentRef;
    readonly consentPolicy?: DocumentRef;
    /** The keys the verifier was told are compromised, and since when. */
    readonly revocations?: readonly { readonly keyId: string; readonly invalidFrom: string }[];
}

/** A check of a verifier vector: its inputs as documents of the fixtures. */
export interface VerifierCase {
    readonly trust?: TrustCase;
    readonly proof?: DocumentRef;
    readonly evidence?: DocumentRef;
    readonly request?: VerifierRequest;
    readonly policy?: VerifierPolicy;
    readonly operator?: DocumentRef;
    readonly transition?: DocumentRef;
    readonly acceptedAt?: string;
    readonly sequence?: number;
    /** Of a trust transition: the digest of the one it follows. */
    readonly previous?: string;
    readonly trustAnchor?: DocumentRef;
    readonly keyStatement?: DocumentRef;
    readonly priceStatement?: DocumentRef;
    readonly tariff?: DocumentRef;
    readonly offer?: DocumentRef;
    readonly provider?: DocumentRef;
    readonly receipt?: DocumentRef;
}

export interface VerifierVector extends Vector, VerifierCase {
    readonly kind:
        | 'meterKey'
        | 'meterKeyValidity'
        | 'historicalMeterEvidence'
        | 'sessionPrice'
        | 'trustTransition'
        | 'chargingDocumentKeys'
        | 'trustPolicyId'
        | 'keyStatementDigest'
        | 'offerHashes'
        | 'publicationReceipt'
        | 'customerConsentReceipt'
        | 'customerConsentVerification';
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    /** Of an accepted vector: what both implementations give, normalized. */
    readonly result?: JSONObject;
    /** Of an accepted vector whose price or consent does not hold: why, as this library words it beside the result. */
    readonly diagnosis?: string;
    /** Of a refusal: the same check, of what the vector is about given otherwise, taken. */
    readonly control?: VerifierCase;
    /** What the refusal names, as both implementations word it. */
    readonly reason?: string;
}

export const verifier = load('poi-verifier.json') as { readonly run: string; readonly vectors: readonly VerifierVector[] };

export interface TariffCostVector extends Vector {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly request: string;
    readonly control?: string;
    readonly result?: JSONObject;
}

export const tariffs = load('poi-tariffs.json') as { readonly vectors: readonly TariffCostVector[] };

export interface StatusStatementCase {
    readonly roamingNetworkId: string;
    readonly operatorId: string;
    readonly statement: string;
    readonly signingKeys: readonly string[];
}

export interface StatusStatementVector extends Vector, StatusStatementCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: StatusStatementCase;
    readonly result?: JSONObject;
}

export interface StatusPointInTimeCase {
    readonly trustAnchor: string;
    readonly stationProof: string;
    readonly evseId: string;
    readonly stationVerifiedAt: string;
    readonly at: string;
    readonly statements: string;
}

export interface StatusPointInTimeVector extends Vector, StatusPointInTimeCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: StatusPointInTimeCase;
    readonly result?: readonly JSONObject[];
}

export interface StatusAvailabilityPolicyCase {
    readonly minimumAvailabilityBasisPoints?: number;
    readonly requireCompleteCoverage?: boolean;
    readonly requireCheckpoints?: boolean;
    readonly requiredWitnesses?: number;
    readonly witnesses?: readonly { readonly id: string; readonly publicKey: string }[];
    readonly revocations?: readonly { readonly keyId: string; readonly invalidFrom: string }[];
}

export interface StatusAvailabilityCase {
    readonly trustAnchor: string;
    readonly stationProof: string;
    readonly evseId: string;
    readonly stationVerifiedAt: string;
    readonly entityType: string;
    readonly entityId: string;
    readonly windowStart: string;
    readonly windowEnd: string;
    readonly statements: string;
    readonly checkpoints?: string;
    readonly proofs?: string;
    readonly policy?: StatusAvailabilityPolicyCase;
}

export interface StatusAvailabilityVector extends Vector, StatusAvailabilityCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: StatusAvailabilityCase;
    readonly result?: JSONObject;
}

export const status = load('poi-status.json') as {
    readonly statements: readonly StatusStatementVector[];
    readonly pointInTime: readonly StatusPointInTimeVector[];
    readonly availability: readonly StatusAvailabilityVector[];
};

export interface DiscoveryPreviousState {
    readonly issuerId: string;
    readonly sequence: number;
    readonly digest: string;
    readonly signedAt: string;
}

export interface DiscoveryTrustListCase {
    readonly curator: string;
    readonly trustList: string;
    readonly at?: string;
    readonly previous?: DiscoveryPreviousState;
}

export interface DiscoveryTrustListVector extends Vector, DiscoveryTrustListCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: DiscoveryTrustListCase;
    readonly result?: JSONObject;
}

export interface DiscoveryLocalWitnessCase {
    readonly id: string;
    readonly organization?: string;
    readonly keyIds: readonly string[];
    readonly fingerprint?: string;
}

export interface DiscoverySelectionCase {
    readonly approvedNetworkIds?: readonly string[];
    readonly approvedWitnessIds?: readonly string[];
    readonly allowWarnings?: boolean;
}

export interface DiscoveryReviewCase extends DiscoveryTrustListCase {
    readonly localAnchors?: readonly string[];
    readonly localWitnesses?: readonly DiscoveryLocalWitnessCase[];
    readonly selection?: DiscoverySelectionCase;
}

export interface DiscoveryReviewVector extends Vector, DiscoveryReviewCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: DiscoveryReviewCase;
    readonly result?: JSONObject;
}

export const discovery = load('poi-discovery.json') as {
    readonly trustLists: readonly DiscoveryTrustListVector[];
    readonly reviews: readonly DiscoveryReviewVector[];
};

export interface LifecycleAbsenceCase {
    readonly roamingNetworkId: string;
    readonly trustAnchor?: string;
    readonly expectedETag?: string;
    readonly proof: string;
    readonly path?: readonly { readonly childArray: string; readonly id: string }[];
    readonly childArray: string;
    readonly targetIds: readonly string[];
    readonly at?: string;
}

export interface LifecycleAbsenceVector extends Vector, LifecycleAbsenceCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: LifecycleAbsenceCase;
    readonly result?: JSONObject;
}

export interface LifecycleArchiveCase {
    readonly segment: string;
    readonly checkpoints?: readonly string[];
    readonly redactTargets?: readonly { readonly entityType: string; readonly entityId: string }[];
    readonly erasedAt?: string;
    readonly reasonText?: string;
}

export interface LifecycleArchiveVector extends Vector, LifecycleArchiveCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    /** What the price and the status statements of the checkpoints are after the redaction, as canonical JSON of both. */
    readonly redactedStatements?: string;
    readonly control?: LifecycleArchiveCase;
    readonly result?: JSONObject;
}

export interface LifecycleEvidenceCase {
    readonly trustAnchor: string;
    readonly operator: string;
    readonly record: string;
    readonly checkpoints: readonly string[];
    readonly previousRecord?: string;
    readonly witnesses?: readonly { readonly witness: string; readonly key: string }[];
    readonly requiredWitnesses?: number;
    readonly requireOperatorQuorum?: boolean;
    readonly at?: string;
    readonly revocations?: readonly { readonly keyId: string; readonly invalidFrom: string }[];
    /** `false`: the operator is not given to the verifier, which still builds its trust context from it. */
    readonly targetOperator?: boolean;
    /** The signature algorithms the verifier counts signatures of; ML-DSA-65 and ML-DSA-87 unless given (14.13). */
    readonly acceptedAlgorithms?: readonly string[];
}

export interface LifecycleEvidenceVector extends Vector, LifecycleEvidenceCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: LifecycleEvidenceCase;
    readonly result?: JSONObject;
}

export interface LifecycleRecoveryCase {
    readonly oldAnchor: string;
    readonly recovery: string;
    readonly anchorCheckpoint: string;
    readonly witnesses: readonly { readonly witness: string; readonly key: string; readonly organization?: string }[];
    readonly oldIdentityKeys: readonly string[];
    readonly requiredAnchorWitnesses: number;
    readonly requiredRecoveryWitnesses: number;
    readonly requiredSurvivingHolders: number;
    readonly allowZeroSurvivingHolders?: boolean;
    readonly at?: string;
    readonly anchorVersion?: string;
    readonly recoveryVersion?: string;
}

export interface LifecycleRecoveryVector extends Vector, LifecycleRecoveryCase {
    readonly basis: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: LifecycleRecoveryCase;
    readonly result?: JSONObject;
}

// Long-term checkpoint evidence chains and trusted archive segments (P9 and P10 of docs/parity-decisions-0.8.0.md): no
// part of the specification yet, their vectors require the capabilities evidenceChain and trustedArchive. Times are
// ISO 8601 in the vectors, milliseconds in the API.

export interface LifetimeText {
    readonly from: string;
    readonly until: string;
    readonly renewBefore: string;
}

export interface WitnessText {
    readonly witness: string;
    readonly key: string;
}

export interface RevocationText {
    readonly keyId: string;
    readonly invalidFrom: string;
}

export interface LifecycleChainCase {
    readonly trustAnchor: string;
    readonly operator: string;
    readonly at: string;
    readonly checkpoints: readonly string[];
    readonly chain: readonly string[];
    readonly observations: readonly { readonly observedAt: string; readonly fullRecordSHA512: string }[];
    readonly policy: {
        readonly version: string;
        readonly hashes: Readonly<Record<string, LifetimeText>>;
        readonly signatures: Readonly<Record<string, LifetimeText & { readonly minPublicKeyBytes: number }>>;
        readonly recordAlgorithms: readonly string[];
        readonly witnesses?: readonly WitnessText[];
        readonly requiredWitnesses?: number;
        readonly revocations?: readonly RevocationText[];
    };
}

export interface LifecycleTrustedArchiveCase {
    readonly trustAnchor: string;
    readonly operator: string;
    readonly at: string;
    readonly segment: string;
    readonly evidence: readonly string[];
    readonly witnesses: readonly WitnessText[];
    readonly requiredWitnesses: number;
    readonly revocations?: readonly RevocationText[];
}

export interface LifecycleVectorOf<C> extends Vector {
    readonly description: string;
    readonly expected: 'accepted' | 'refused';
    readonly reason?: string;
    readonly control?: C;
    readonly result?: JSONObject;
}

export const lifecycle = load('poi-lifecycle.json') as {
    readonly absenceProofs: readonly LifecycleAbsenceVector[];
    readonly archiveSegments: readonly LifecycleArchiveVector[];
    readonly evidenceRecords: readonly LifecycleEvidenceVector[];
    readonly epochRecoveries: readonly LifecycleRecoveryVector[];
    readonly evidenceChains: readonly (LifecycleChainCase & LifecycleVectorOf<LifecycleChainCase>)[];
    readonly trustedArchiveSegments: readonly (LifecycleTrustedArchiveCase & LifecycleVectorOf<LifecycleTrustedArchiveCase>)[];
};

/** The vendored fixtures of ChargyWebApp: next to the vector files, by their name. */
const CHARGY_RUN = join(VECTORS, verifier.run.split('/').pop() ?? verifier.run);

/**
 * The files read, each parsed once, by their path: a file of the fixtures and one the generator made may share a name. Every
 * document given of one is a copy.
 */
const chargyFiles = new Map<string, JSONValue>();

/**
 * A document of the fixtures, or of those the generator makes of them, read as POI reads JSON: a pointer on into a string
 * reads the string as a JSON document, and so does one ending at a string of a JSON object.
 */
export function chargyDocument(ref: DocumentRef): JSONValue {
    const path = join(ref.documents === undefined ? CHARGY_RUN : join(VECTORS, ref.documents), ref.file);

    let file = chargyFiles.get(path);

    if (file === undefined) {
        file = parseJSON(readFileSync(path, 'utf8'));
        chargyFiles.set(path, file);
    }

    const value = tokens(ref.pointer).reduce(
        (value, token) => step(typeof value === 'string' ? parseJSON(value) : value, token, ref.file),
        file,
    );

    return typeof value === 'string' && value.startsWith('{') ? parseJSON(value) : clone(value);
}
