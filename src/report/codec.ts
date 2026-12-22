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

import { decode } from '@vanaheimr/metrological-cbor';
import { cborToJson, deterministicCbor } from '../encoding/cbor.ts';
import { bytesEqual, utf8 } from '../encoding/text.ts';
import { isInterrupted, POIError } from '../errors.ts';
import { canonicalJSON } from '../json/canonical.ts';
import { parseJSON } from '../json/parse.ts';
import type { JSONValue } from '../json/value.ts';
import { MAX_REPORT_BYTES, type VerificationReport } from './model.ts';
import { demand, validateReport } from './schema.ts';

function read(action: () => VerificationReport): VerificationReport {
    try {
        return action();
    } catch (error) {
        if (error instanceof POIError && (error.reasonCode === 'REPORT_INVALID' || isInterrupted(error))) throw error;
        throw new POIError('Malformed verification report', { code: 'REPORT_INVALID', cause: error });
    }
}

/** Canonical Styx JSON, including integer timestamps and elapsed milliseconds. */
export function serializeVerificationReport(report: VerificationReport): string {
    return canonicalJSON(validateReport(report) as unknown as JSONValue);
}

export function parseVerificationReport(text: string): VerificationReport {
    return read(() => {
        demand(text.length <= MAX_REPORT_BYTES && utf8(text).length <= MAX_REPORT_BYTES, 'JSON size');
        const report = validateReport(parseJSON(text));
        demand(canonicalJSON(report as unknown as JSONValue) === text, 'noncanonical JSON');
        return report;
    });
}

/** mCBOR over the lossless JSON subset. This profile contains no measured quantities. */
export function encodeVerificationReportToMcbor(report: VerificationReport): Uint8Array {
    return deterministicCbor(validateReport(report) as unknown as JSONValue);
}

export function decodeVerificationReportMcbor(bytes: Uint8Array): VerificationReport {
    return read(() => {
        demand(bytes.length <= MAX_REPORT_BYTES, 'CBOR size');
        const value = cborToJson(
            decode(bytes, {
                strict: true,
                limits: {
                    maxDepth: 64,
                    maxItems: 2_000_000,
                    maxArrayItems: 100_000,
                    maxStringBytes: MAX_REPORT_BYTES,
                },
            }),
        );
        const report = validateReport(value);
        demand(bytesEqual(deterministicCbor(value), bytes), 'noncanonical CBOR');
        return report;
    });
}
