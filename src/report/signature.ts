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

import { cbor, CoseHeaders, CoseSign1, HeaderLabel, label, type CoseKey } from '@vanaheimr/cose';
import { bytesEqual, toHex } from '../encoding/text.ts';
import { POIError } from '../errors.ts';
import { decodeVerificationReportMcbor, encodeVerificationReportToMcbor } from './codec.ts';
import { MAX_REPORT_BYTES, REPORT_CONTENT_TYPE, type VerificationReport } from './model.ts';
import { demand } from './schema.ts';
import { isFreshReport } from './verification.ts';

function headers(key: CoseKey): CoseHeaders {
    if (key.algorithm === null)
        throw new POIError('An explicit report signing algorithm is required', { code: 'REPORT_SIGNER_UNTRUSTED' });
    return CoseHeaders.create(key.algorithm)
        .set(label(HeaderLabel.contentType), cbor.text(REPORT_CONTENT_TYPE))
        .set(label(HeaderLabel.keyIdentifier), cbor.bytes(key.publicKey().thumbprint('sha256')));
}

/** Only an immutable local run or replay can become a signed report. */
export function signVerificationReportCose(report: VerificationReport, key: CoseKey): Uint8Array {
    demand(isFreshReport(report), 'run or replay before signing');
    demand(key.isPrivate, 'private signing key required');
    const payload = encodeVerificationReportToMcbor(report);
    return CoseSign1.signWithHeaders(payload, key, headers(key), null, { canonicalizePayload: false }).toBytes();
}

export interface AuthenticatedVerificationReport {
    readonly report: VerificationReport;
    readonly algorithm: string;
    readonly signerSha256: string;
}

/** Authenticate even negative decisions. Trust in the signer comes solely from the supplied public key. */
export function verifyVerificationReportCose(bytes: Uint8Array, key: CoseKey): AuthenticatedVerificationReport {
    if (key.isPrivate || key.algorithm === null)
        throw new POIError('Pin a public report key and algorithm', { code: 'REPORT_SIGNER_UNTRUSTED' });
    demand(bytes.length <= MAX_REPORT_BYTES + 1024 * 1024, 'envelope size');
    let envelope: CoseSign1;
    try {
        envelope = CoseSign1.parse(bytes, { maxMessageBytes: MAX_REPORT_BYTES + 1024 * 1024 });
    } catch (cause) {
        throw new POIError('Invalid COSE_Sign1', { code: 'REPORT_INVALID', cause });
    }
    demand(
        envelope.isTagged &&
            envelope.payload !== null &&
            envelope.unprotectedHeader.isEmpty &&
            bytesEqual(bytes, envelope.toBytes()),
        'COSE_Sign1 profile',
    );
    if (!bytesEqual(envelope.protectedHeaderBytes, headers(key).toProtectedBytes()))
        throw new POIError('Unexpected protected report headers', { code: 'REPORT_SIGNER_UNTRUSTED' });
    try {
        if (!envelope.verify(key, { expectedAlgorithm: key.algorithm }).verified)
            throw new POIError('Invalid report signature', { code: 'SIGNATURE_INVALID' });
    } catch (cause) {
        throw new POIError('Invalid report signature', { code: 'SIGNATURE_INVALID', cause });
    }
    return Object.freeze({
        report: decodeVerificationReportMcbor(envelope.payload),
        algorithm: key.algorithm.name,
        signerSha256: toHex(key.thumbprint('sha256')),
    });
}
