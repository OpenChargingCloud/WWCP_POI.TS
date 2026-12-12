// Deterministic xorshift32 streams for tests only. Every case can be replayed independently.
export function defined<T>(item: T | undefined): T {
    if (item === undefined) throw new Error('Missing generated test input');
    return item;
}

function setting(name: string, fallback: number, maximum: number): number {
    const value = Number(process.env[name] ?? fallback);
    if (!Number.isSafeInteger(value) || value < 1 || value > maximum)
        throw new Error(`${name} must be an integer between 1 and ${maximum}`);
    return value;
}

export function generated(property: (below: (exclusive: number) => number) => void, defaultRuns = 32): void {
    const seed = setting('WWCP_FUZZ_SEED', 0x5eed1234, 0xffffffff);
    const runs = setting('WWCP_FUZZ_RUNS', defaultRuns, 10000);
    for (let index = 0; index < runs; index++) {
        const caseSeed = ((seed + Math.imul(index, 0x9e3779b9)) >>> 0) || 1;
        let state = caseSeed;
        try {
            property(exclusive => {
                if (!Number.isSafeInteger(exclusive) || exclusive < 1) throw new Error('Empty generator range');
                state ^= state << 13;
                state ^= state >>> 17;
                state ^= state << 5;
                return Math.floor((state >>> 0) / 0x100000000 * exclusive);
            });
        } catch (cause) {
            throw new Error(`Case ${index} failed. Replay with WWCP_FUZZ_SEED=${caseSeed} WWCP_FUZZ_RUNS=1`, { cause });
        }
    }
}
