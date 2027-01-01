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

import type { POIErrorCode } from '../errors.ts';
import type { VerificationLimits, VerificationUsage } from '../verificationBudget.ts';
import type { VerificationStep } from '../verificationTrace.ts';
import type { VerifyMeterKeyRequest } from '../verifier/measurementKeys.ts';
import type { HistoricalMeterPolicy } from '../verifier/historicalMeasurements.ts';
import type { QIDigitalBundlePolicy, QIDigitalComplianceLevel, VerifyQIDigitalBundleBaseRequest } from '../verifier/qiDigital.ts';

export const REPORT_VERSION = 1;
export const REPORT_SOFTWARE = Object.freeze({ name: '@open-charging-cloud/wwcp-poi', version: '0.10.0' });
export const REPORT_CONTENT_TYPE = 'application/vnd.openchargingcloud.wwcp-poi-verification-report+cbor';
export const MAX_REPORT_BYTES = 32 * 1024 * 1024;
export const MAX_EVIDENCE_BYTES = 16 * 1024 * 1024;

export type ReportRole =
    | 'network'
    | 'document'
    | 'ptb-xml'
    | 'trust-anchor'
    | 'station-proof'
    | 'session'
    | 'key-statement'
    | 'historical-evidence'
    | 'witnesses'
    | 'session-evidence';

interface Provenance {
    readonly role: ReportRole;
    /** Local label only. Never dereferenced. Omit credentials and personal data. */
    readonly source?: string;
    readonly receivedAt?: number;
}

export interface ReportInput extends Provenance {
    readonly bytes: Uint8Array;
}

export interface ReportEvidence extends Provenance {
    readonly byteLength: number;
    readonly sha256: string;
    readonly base64?: string;
}

type QITarget = Omit<VerifyQIDigitalBundleBaseRequest, 'documents' | 'xmlDocuments' | 'at' | 'policy'>;
type MeterTarget = VerifyMeterKeyRequest & { readonly measurementTimes: readonly number[] };
type MeterPolicy = Omit<HistoricalMeterPolicy, 'witnesses'> & {
    readonly trustedIdentityKeyIds: readonly string[];
    readonly witnessesSha256?: string;
};
type SessionPolicy = Pick<MeterPolicy, 'witnessesSha256' | 'requiredWitnesses'>;

interface Plan {
    /** UTC Unix milliseconds. Never inferred from the host clock. */
    readonly evaluatedAt: number;
    /** Locally authorized SHA-256 of network bytes or trust anchor text. */
    readonly authoritySha256: string;
    readonly limits?: VerificationLimits;
}

export type VerificationReportPlan = Plan &
    (
        | { readonly profile: 'qi-bundle'; readonly target: QITarget; readonly policy: QIDigitalBundlePolicy }
        | { readonly profile: 'historical-meter'; readonly target: MeterTarget; readonly policy: MeterPolicy }
        | { readonly profile: 'session-evidence'; readonly target: { readonly evseId: string }; readonly policy: SessionPolicy }
    );

export interface ReportOptions {
    readonly evidence?: 'digests' | 'full';
    readonly signal?: { readonly aborted: boolean };
    /** Monotonic milliseconds for the elapsed runtime only. */
    readonly clock?: () => number;
    /** UTC Unix milliseconds of the wall clock, read once as the report is completed: its `createdAt`. `Date.now` by default. */
    readonly now?: () => number;
}

/**
 * How a replay is compared with the original. `exact` (the default) compares everything but the creation time and the
 * elapsed runtime. `findings` compares only the inputs, the configuration and the decision: the report of another version
 * or of other software is confirmed without its software, time zone database, trace, algorithms and counters.
 */
export type ReplayMatch = 'exact' | 'findings';

export interface ReplayOptions extends Omit<ReportOptions, 'evidence'> {
    readonly match?: ReplayMatch;
}

export type ReportFinding =
    | { readonly profile: 'qi-bundle'; readonly complianceLevel: QIDigitalComplianceLevel; readonly validUntil?: number }
    | {
          readonly profile: 'historical-meter';
          readonly keyIds: readonly string[];
          readonly keyAlgorithms: readonly string[];
          readonly independentTime: 'not-proven';
          readonly latestVersion: 'not-proven';
          readonly publicationRequired: boolean;
      }
    | {
          readonly profile: 'session-evidence';
          readonly commitId: string;
          readonly chargingStarted: number;
          readonly checkpoints: number;
      };

export type ReportDecision =
    | { readonly result: 'valid'; readonly finding: ReportFinding }
    | { readonly result: 'invalid' | 'incomplete'; readonly reasonCode: POIErrorCode };

/** A versioned observation. Neither decoding nor authenticating it authorizes the underlying evidence. */
export interface VerificationReport {
    readonly version: typeof REPORT_VERSION;
    /** The software that created the report. Any name: reports of other implementations may be read and compared by findings. */
    readonly software: { readonly name: string; readonly version: string };
    /** UTC Unix milliseconds when the report was created, by the wall clock of its creator. Signed, never replayed. */
    readonly createdAt: number;
    readonly profile: VerificationReportPlan['profile'];
    /** UTC Unix milliseconds the evidence was evaluated at, as the plan chose it. */
    readonly evaluatedAt: number;
    readonly timeBasis: 'evaluation' | 'signed-measurement-timestamps' | 'charging-start';
    readonly timeZoneDatabase: string;
    readonly authoritySha256: string;
    readonly policy: VerificationReportPlan['policy'];
    readonly targetSha256: string;
    readonly target?: VerificationReportPlan['target'];
    readonly limits: Required<VerificationLimits>;
    readonly evidence: 'digests' | 'full';
    readonly inputsSha256: string;
    readonly inputs: readonly ReportEvidence[];
    readonly configurationSha256: string;
    readonly algorithms: readonly string[];
    readonly decision: ReportDecision;
    readonly steps: readonly VerificationStep[];
    readonly usage: VerificationUsage;
}
