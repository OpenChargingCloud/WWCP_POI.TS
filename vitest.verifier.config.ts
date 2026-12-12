import { defineConfig } from 'vitest/config';
import base from './vitest.config.ts';

// Keep this focused run separate from the full Node coverage report. Each floor
// applies only to branches exercised by the listed verifier suites.
const thresholds = {
    'src/verificationBudget.ts':               { branches: 80 },
    'src/verifier/archiveRedaction.ts':        { branches: 70 },
    'src/verifier/evidence.ts':                { branches: 90 },
    'src/verifier/historicalMeasurements.ts':  { branches: 84 },
    'src/verifier/longTermEvidence.ts':        { branches: 80 },
    'src/verifier/measurementKeys.ts':         { branches: 72 },
    'src/verifier/qiDigital.ts':               { branches: 73 },
    'src/verifier/sessionPrices.ts':           { branches: 72 },
};

export default defineConfig({
    test: {
        ...base.test,
        name: 'verifier',
        include: [
            'tests/evidence.test.ts',
            'tests/historicalMeasurements.test.ts',
            'tests/lifecycle.test.ts',
            'tests/longTermEvidence.test.ts',
            'tests/generated.test.ts',
            'tests/measurementKeys.test.ts',
            'tests/measurementPublicKey.test.ts',
            'tests/chargingStationMeasurement.test.ts',
            'tests/qidigital.test.ts',
            'tests/sessionPrices.test.ts',
            'tests/verificationTrace.test.ts',
            'tests/verificationBudget.test.ts',
            'tests/pricePublication.test.ts',
            'tests/meterCertificateChainRules.test.ts',
        ],
        coverage: {
            include: Object.keys(thresholds),
            thresholds,
            reporter: ['text', 'html', 'json-summary'],
            reportsDirectory: 'artifacts/verifier-coverage',
        },
    },
});
