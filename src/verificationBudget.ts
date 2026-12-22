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

import { POIError, type POIErrorCode } from './errors.ts';

export interface VerificationLimits {
    readonly maxDocumentBytes?: number;
    readonly maxNestingDepth?: number;
    readonly maxSignatures?: number;
    readonly maxSignatureVerifications?: number;
    readonly maxHashes?: number;
    readonly maxHistoricalVersions?: number;
    readonly maxMeasurementTimes?: number;
    readonly maxMeterCandidates?: number;
    readonly maxCheckpoints?: number;
    readonly maxMerkleProofDepth?: number;
    readonly maxArchiveCommits?: number;
    readonly maxPriceStatements?: number;
    readonly maxTraceSteps?: number;
    readonly maxVerificationTimeMs?: number;
}

/** Local starting values for an online review. Protocol and parser constraints still apply. */
export const DEFAULT_VERIFICATION_LIMITS: Required<VerificationLimits> = Object.freeze({
    maxDocumentBytes: 16 * 1024 * 1024,
    maxNestingDepth: 256,
    maxSignatures: 256,
    maxSignatureVerifications: 4096,
    maxHashes: 100_000,
    maxHistoricalVersions: 64,
    maxMeasurementTimes: 4096,
    maxMeterCandidates: 8192,
    maxCheckpoints: 256,
    maxMerkleProofDepth: 64,
    maxArchiveCommits: 10_000,
    maxPriceStatements: 1024,
    maxTraceSteps: 50_000,
    maxVerificationTimeMs: 30_000,
});

export interface VerificationBudgetOptions {
    readonly limits?: VerificationLimits;
    readonly signal?: { readonly aborted: boolean };
    /** Monotonic milliseconds, independent of signed timestamps and authorization clocks. */
    readonly clock?: () => number;
}

export interface VerificationUsage {
    readonly signatureVerifications: number;
    readonly signatureCacheHits: number;
    readonly materialCacheHits: number;
    readonly hashes: number;
    readonly meterCandidates: number;
    readonly traceSteps: number;
    readonly elapsedMs: number;
}

type Limit = keyof VerificationLimits;
type Counter = Exclude<keyof VerificationUsage, 'elapsedMs' | 'signatureCacheHits' | 'materialCacheHits'>;
const counterLimits: Record<Counter, Limit> = {
    hashes: 'maxHashes',
    signatureVerifications: 'maxSignatureVerifications',
    meterCandidates: 'maxMeterCandidates',
    traceSteps: 'maxTraceSteps',
};
const reasons: Partial<Record<Limit, POIErrorCode>> = {
    maxDocumentBytes: 'DOCUMENT_TOO_LARGE',
    maxNestingDepth: 'NESTING_LIMIT_EXCEEDED',
    maxSignatures: 'SIGNATURE_LIMIT_EXCEEDED',
    maxSignatureVerifications: 'VERIFICATION_BUDGET_EXCEEDED',
    maxHashes: 'VERIFICATION_BUDGET_EXCEEDED',
    maxMeterCandidates: 'VERIFICATION_BUDGET_EXCEEDED',
};

// Synchronous dynamic scope only. No budget or cached verification survives the callback.
interface SignatureInputs {
    readonly algorithm: string;
    readonly curve: unknown;
    readonly key: Uint8Array;
    readonly input: Uint8Array;
}

let active: Operation | undefined;

function enter(scope: Operation): void {
    if (active !== undefined) throw new POIError('Nested verification operation', { code: 'INVALID_POLICY' });
    active = scope;
}

/** Internal hook for parsers, cryptographic primitives and collectors. */
export function currentBudget(): Operation | undefined {
    return active;
}

// A cache lives only as long as its operation. Never cache time or policy decisions.
export function materialCache<T>(): (key: string, parse: () => T) => T {
    const scopes = new WeakMap<Operation, Map<string, T>>();
    return (key, parse) => {
        const scope = active;
        if (scope === undefined || key.length > 16_384) return parse();
        scope.poll();
        const entries = scopes.get(scope) ?? new Map<string, T>();
        const cached = entries.get(key);
        if (cached !== undefined) {
            scope.counts.materialCacheHits++;
            return cached;
        }
        const parsed = parse();
        if (entries.size < 32) {
            entries.set(key, parsed);
            scopes.set(scope, entries);
        }
        return parsed;
    };
}

export function limitedList<T>(limit: Limit, values: T[]): T[] {
    active?.ensure(limit, values.length);
    return values;
}

/** One operation per instance. A resource interruption takes precedence over intermediate diagnoses. */
export class VerificationBudget {
    public readonly limits: Required<VerificationLimits>;
    private readonly options: VerificationBudgetOptions;
    private used = false;
    private observed: readonly string[] = Object.freeze([]);

    /** Hash and signature algorithms reached by this operation, including unsuccessful attempts. */
    public get algorithms(): readonly string[] {
        return this.observed;
    }
    private snapshot: VerificationUsage = {
        signatureVerifications: 0,
        signatureCacheHits: 0,
        materialCacheHits: 0,
        hashes: 0,
        meterCandidates: 0,
        traceSteps: 0,
        elapsedMs: 0,
    };

    constructor(options: VerificationBudgetOptions = {}) {
        this.limits = Object.freeze({ ...DEFAULT_VERIFICATION_LIMITS, ...options.limits });
        for (const [name, value] of Object.entries(this.limits)) {
            if (!Object.hasOwn(DEFAULT_VERIFICATION_LIMITS, name) || !Number.isSafeInteger(value) || value < 0)
                throw new POIError('Invalid verification limit ' + name, { code: 'INVALID_POLICY' });
        }
        this.options = { signal: options.signal, clock: options.clock };
    }

    public get usage(): VerificationUsage {
        return Object.freeze({ ...this.snapshot });
    }

    /** Synchronous only. Call check outside run so an interrupted operation cannot return a partial result. */
    public run<T>(operation: () => T & (T extends PromiseLike<unknown> ? never : unknown)): T {
        if (active !== undefined || this.used)
            throw new POIError('Use one verification budget per synchronous operation', { code: 'INVALID_POLICY' });
        this.used = true;
        const scope = new Operation(this.limits, this.options);
        try {
            return scope.run<T>(operation);
        } finally {
            this.observed = Object.freeze([...scope.algorithms].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
            this.snapshot = { ...scope.counts, elapsedMs: scope.elapsed };
        }
    }
}

/** Internal per-request state. Only synchronous sections install it, never across an await. */
export class Operation {
    public run<T>(operation: () => T): T {
        enter(this);
        try {
            this.poll();
            const result = operation();
            if (
                result !== null &&
                (typeof result === 'object' || typeof result === 'function') &&
                'then' in result &&
                typeof result.then === 'function'
            )
                throw new POIError('Verification budgets require synchronous operations', { code: 'INVALID_POLICY' });
            return result;
        } finally {
            try {
                this.poll();
            } finally {
                active = undefined;
            }
        }
    }

    public readonly algorithms = new Set<string>();
    public readonly signatureCache = new Map<string, SignatureInputs>();
    public readonly counts = {
        signatureVerifications: 0,
        signatureCacheHits: 0,
        materialCacheHits: 0,
        hashes: 0,
        meterCandidates: 0,
        traceSteps: 0,
    };
    public elapsed = 0;
    private readonly clock: () => number;
    private readonly start: number;
    private failure?: POIError;

    constructor(
        public readonly limits: Required<VerificationLimits>,
        private readonly options: VerificationBudgetOptions,
    ) {
        this.clock = options.clock ?? ((): number => performance.now());
        this.start = this.clock();
    }

    private stop(code: POIErrorCode, message: string): never {
        this.failure ??= new POIError(message, { code });
        throw this.failure;
    }

    public poll(): void {
        if (this.failure !== undefined) throw this.failure;
        if (this.options.signal?.aborted === true) this.stop('VERIFICATION_ABORTED', 'Verification cancelled by the caller');
        const elapsed = this.clock() - this.start;
        if (!Number.isFinite(elapsed) || elapsed < this.elapsed)
            this.stop('INVALID_POLICY', 'The verification clock must be finite and monotonic');
        this.elapsed = elapsed;
        if (elapsed >= this.limits.maxVerificationTimeMs)
            this.stop('VERIFICATION_TIMEOUT', 'Verification reached maxVerificationTimeMs');
    }

    public ensure(limit: Limit, amount: number): void {
        this.poll();
        if (amount > this.limits[limit]) this.stop(reasons[limit] ?? 'RESOURCE_LIMIT_EXCEEDED', 'Verification exceeds ' + limit);
    }

    public consume(counter: Counter): void {
        this.ensure(counterLimits[counter], this.counts[counter] + 1);
        this.counts[counter]++;
    }

    public cacheHit(): void {
        this.poll();
        this.counts.signatureCacheHits++;
    }
}
