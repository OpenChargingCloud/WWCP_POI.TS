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

import { type KeyUsage, KeyUsages } from '../../keys.ts';
import {
    type Id,
    freeId,
    caseId,
    evseGroupId,
    stationGroupId,
    poolGroupId,
    poolId,
    stationId,
    evseId,
    tariffId,
    tariffGroupId,
    evseTemplateId,
    stationTemplateId,
    poolTemplateId,
    tariffTemplateId,
    operatorOf as operatorOfId,
} from '../../network/poiJSON.ts';

/** The arrays of the roaming network holding the parties, by their entity type. */
export const NETWORK_ARRAYS: Readonly<Record<string, string>> = {
    ChargingStationOperator: 'chargingStationOperators',
    EMobilityProvider: 'eMobilityProviders',
    GridOperator: 'gridOperators',
    ParkingOperator: 'parkingOperators',
    ChargingStationManufacturer: 'chargingStationManufacturers',
    EnergyMeterManufacturer: 'energyMeterManufacturers',
    TransparencySoftwareManufacturer: 'transparencySoftwareManufacturers',
    ConformityAssessmentBody: 'conformityAssessmentBodies',
    CalibrationLaboratory: 'calibrationLaboratories',
};

/** The parties: the RNO adds and removes them, they own their other properties (4.1). */
export const PARTIES = new Set([
    'ChargingStationOperator',
    'EMobilityProvider',
    'GridOperator',
    'ParkingOperator',
    'ChargingStationManufacturer',
    'EnergyMeterManufacturer',
    'TransparencySoftwareManufacturer',
    'ConformityAssessmentBody',
    'CalibrationLaboratory',
]);

const REGISTRY_PROPERTIES = ['name', 'description', 'dataSource', 'address', 'homepage', 'hotline', 'customData'];

const PARTY_PROPERTIES = [...REGISTRY_PROPERTIES, 'signingKeys', 'identityKeys'];

const CONTACT_PROPERTIES = ['dataLicenses', 'logos', 'geoLocation', 'telephone', 'eMailAddress', 'termsAndConditions'];

const MANUFACTURER_PROPERTIES = [...PARTY_PROPERTIES, ...CONTACT_PROPERTIES];

export const RNO_PROPERTIES = [
    ...REGISTRY_PROPERTIES,
    'identityKeys',
    'eMailAddress',
    'hotlineEMailAddress',
    'minConsensus',
    'keyStatement',
    'signingKeyCertificates',
];

/**
 * The parties and the roaming network operator in words, and the properties of theirs a change set can update or remove
 * (`ChangeableOperatorProperties` and the registries of RoamingNetwork.RegistryChanges.cs): not their identification and
 * timestamps, nor the children they change on their own.
 */
export const PARTY_REGISTRIES: Readonly<
    Record<string, { readonly what: string; readonly article: string; readonly changeable: readonly string[] }>
> = {
    RoamingNetworkOperator: { what: 'roaming network operator', article: 'a', changeable: RNO_PROPERTIES },
    ChargingStationOperator: {
        what: 'charging station operator',
        article: 'a',
        changeable: [...MANUFACTURER_PROPERTIES, 'webPaymentURL', 'evTaler', 'brands'],
    },
    EMobilityProvider: { what: 'e-mobility provider', article: 'an', changeable: MANUFACTURER_PROPERTIES },
    GridOperator: { what: 'grid operator', article: 'a', changeable: PARTY_PROPERTIES },
    ParkingOperator: { what: 'parking operator', article: 'a', changeable: PARTY_PROPERTIES },
    ChargingStationManufacturer: { what: 'charging station manufacturer', article: 'a', changeable: MANUFACTURER_PROPERTIES },
    EnergyMeterManufacturer: { what: 'energy meter manufacturer', article: 'an', changeable: MANUFACTURER_PROPERTIES },
    TransparencySoftwareManufacturer: {
        what: 'transparency software manufacturer',
        article: 'a',
        changeable: [
            ...MANUFACTURER_PROPERTIES,
            'craRole',
            'vulnerabilityContact',
            'vulnerabilityReporting',
            'vulnerabilityDisclosurePolicy',
            'securityAdvisories',
        ],
    },
    ConformityAssessmentBody: {
        what: 'conformity assessment body',
        article: 'a',
        changeable: [...MANUFACTURER_PROPERTIES, 'notifiedBodyNumber', 'notifiedFor'],
    },
    CalibrationLaboratory: {
        what: 'calibration laboratory',
        article: 'a',
        changeable: [...MANUFACTURER_PROPERTIES, 'accreditations'],
    },
};

/** The embedded children a party is not added with, but adds on its own (`PartyChildren`). */
export const PARTY_CHILDREN: Readonly<Record<string, readonly string[]>> = {
    ChargingStationOperator: [
        'chargingPools',
        'chargingTariffs',
        'EVSETemplates',
        'chargingStationTemplates',
        'chargingPoolTemplates',
        'chargingTariffTemplates',
        'energyMeterTemplates',
        'EVSEGroups',
        'chargingStationGroups',
        'chargingPoolGroups',
        'chargingTariffGroups',
        'energyMeterGroups',
        'chargingTariffOffers',
        'parkingSpaces',
    ],
    EMobilityProvider: ['EVSEGroups', 'chargingStationGroups', 'chargingPoolGroups', 'chargingTariffOffers'],
    GridOperator: ['gridConnectionPoints', 'energyMeterTemplates', 'energyMeterGroups'],
    ParkingOperator: [
        'parkingGarages',
        'parkingSpaces',
        'parkingSensors',
        'parkingSpaceTemplates',
        'parkingSpaceGroups',
        'parkingProducts',
    ],
    ChargingStationManufacturer: ['chargingStationModels'],
    EnergyMeterManufacturer: ['energyMeterModels'],
    TransparencySoftwareManufacturer: ['transparencySoftware'],
    ConformityAssessmentBody: ['certificates'],
    CalibrationLaboratory: [],
};

/**
 * Entities a party embeds and changes on its own, without runtime status and timestamps: the models of a charging station
 * or energy meter manufacturer, the releases of a transparency software manufacturer and the certificates of a conformity
 * assessment body (ChargingStationManufacturer.md, EnergyMeterManufacturer.md, TransparencySoftwareManufacturer.md,
 * ConformityAssessmentBody.md).
 */
export interface PartyChildType {
    readonly parentType: string;
    readonly parents: string;
    readonly property: string;
    readonly what: string;
    readonly usage: KeyUsage;
    readonly changeable: readonly string[];
    /** Its party in words, when its identification is unique within its party only: then every change names its party. */
    readonly inParent?: string;
    /** Whether it keeps the version it was added with: a new version is a new release (S31). */
    readonly keepsVersion?: boolean;
}

export const PARTY_CHILD_TYPES: Readonly<Record<string, PartyChildType>> = {
    ChargingStationModel: {
        parentType: 'ChargingStationManufacturer',
        parents: 'chargingStationManufacturers',
        property: 'chargingStationModels',
        what: 'charging station model',
        usage: KeyUsages.Models,
        changeable: [
            'name',
            'description',
            'hardwareRevisions',
            'firmwareVersions',
            'productURL',
            'datasheetURL',
            'images',
            'maxPower',
            'currentTypes',
            'connectorTypes',
            'numberOfEVSEs',
            'customData',
        ],
        inParent: 'manufacturer',
    },

    EnergyMeterModel: {
        parentType: 'EnergyMeterManufacturer',
        parents: 'energyMeterManufacturers',
        property: 'energyMeterModels',
        what: 'energy meter model',
        usage: KeyUsages.Models,
        changeable: [
            'name',
            'description',
            'hardwareRevisions',
            'firmwareVersions',
            'productURL',
            'datasheetURL',
            'images',
            'currentTypes',
            'maxCurrent',
            'accuracyClass',
            'measurands',
            'signatureMethods',
            'customData',
        ],
        inParent: 'manufacturer',
    },

    TransparencySoftware: {
        parentType: 'TransparencySoftwareManufacturer',
        parents: 'transparencySoftwareManufacturers',
        property: 'transparencySoftware',
        what: 'transparency software release',
        usage: KeyUsages.Software,
        // Not its version: a new version is a new release, so that a certificate naming a release names the version that
        // was assessed.
        changeable: [
            'name',
            'openSourceLicenses',
            'logo',
            'howToUse',
            'moreInformation',
            'sourceCodeRepository',
            'supportUntil',
            'declarationOfConformity',
            'softwareBillOfMaterials',
        ],
        keepsVersion: true,
    },

    ConformityCertificate: {
        parentType: 'ConformityAssessmentBody',
        parents: 'conformityAssessmentBodies',
        property: 'certificates',
        what: 'certificate',
        usage: KeyUsages.Certificates,
        changeable: [
            'legislation',
            'chargingStationModel',
            'hardwareRevisions',
            'firmwareVersions',
            'chargingStationManufacturerId',
            'energyMeterModel',
            'energyMeterManufacturerId',
            'energyMeters',
            'documentNumber',
            'documentURL',
            'verifiedTransparencySoftwareIds',
            'compatibleTransparencySoftwareIds',
            'notBefore',
            'notAfter',
            'statedBy',
        ],
    },
};

/**
 * Energy meter templates and groups: children of the charging station operator or the grid operator embedding them, which
 * an `Add` names as its parent (`TryApplyEnergyMeterChildChange` of the C# implementation).
 */
export interface EnergyMeterChildType {
    readonly property: string;
    readonly what: string;
    readonly changeable: readonly string[];
}

export const ENERGY_METER_CHILD_TYPES: Readonly<Record<string, EnergyMeterChildType>> = {
    EnergyMeterTemplate: {
        property: 'energyMeterTemplates',
        what: 'energy meter template',
        changeable: [
            'name',
            'description',
            'dataSource',
            'customData',
            'role',
            'manufacturerId',
            'modelId',
            'modelURL',
            'hardwareRevision',
            'firmwareVersion',
            'transparencySoftwareStatus',
            'signatureMethods',
            'certificateIds',
        ],
    },

    EnergyMeterGroup: {
        property: 'energyMeterGroups',
        what: 'energy meter group',
        changeable: ['name', 'description', 'dataSource', 'energyMeterIds', 'customData'],
    },
};

/**
 * Entities a party embeds and changes on its own, identified within the roaming network: the charging tariff offers of
 * charging station operators and e-mobility providers, the groups of e-mobility providers, the grid connection points of
 * grid operators, the parking data of parking operators and the parking spaces of charging station operators
 * (RoamingNetwork.OfferChanges.cs, ProviderChanges.cs, GridChanges.cs and ParkingChanges.cs of WWCP_POI3).
 */
export interface EmbeddedType {
    readonly what: string;
    /** The parties embedding one, in the order they are looked at, with the property of each holding them. */
    readonly owners: Readonly<Record<string, string>>;
    /** Its identification as its type reads and compares it. */
    readonly id: (given: string) => Id | undefined;
    readonly changeable: readonly string[];
    /** Whether it has a `created` and a `lastChange`: not a grid connection point or a parking product. */
    readonly timestamps: boolean;
    readonly usage: KeyUsage;
    /** Whom an `Add` naming no fitting parent needs, by the parent it names. */
    readonly addNeeds: (parentType: string | undefined) => string;
    /** Whether the roaming network operator signs in the place of an owner without signing keys (`SignerOf`). */
    readonly inPlace: boolean;
}

const BASE_PROPERTIES = ['name', 'description', 'dataSource'];

const PARKING_SPACE_PROPERTIES = [
    'geoLocation',
    'parkingGarageId',
    'parkingSensorIds',
    'chargingStationIds',
    'parkingProductIds',
    'parkingRestrictions',
    'euVehicleCategories',
    'physicalReference',
    'vehicleTypes',
    'restrictedToVehicleTypes',
    'maxVehicleWeight',
    'maxVehicleHeight',
    'maxVehicleLength',
    'maxVehicleWidth',
    'length',
    'width',
    'evsePosition',
    'direction',
    'surface',
    'slope',
    'driveThrough',
    'reservationRequired',
    'timeLimit',
    'roofed',
    'illuminated',
    'refrigerationOutlet',
    'dangerousGoodsAllowed',
    'protectedArea',
    'standards',
    'images',
];

const providerGroup = (what: string, property: string, id: (given: string) => Id | undefined, members: string): EmbeddedType => ({
    what,
    owners: { EMobilityProvider: property },
    id,
    changeable: [...BASE_PROPERTIES, members, 'customData'],
    timestamps: true,
    usage: KeyUsages.Infrastructure,
    addNeeds: () => 'EMobilityProvider',
    inPlace: true,
});

const parking = (
    what: string,
    property: string,
    changeable: readonly string[],
    more: Partial<EmbeddedType> = {},
): EmbeddedType => ({
    what,
    owners: { ParkingOperator: property },
    id: freeId,
    changeable,
    timestamps: true,
    usage: KeyUsages.Infrastructure,
    addNeeds: () => 'ParkingOperator',
    inPlace: false,
    ...more,
});

export const EMBEDDED_TYPES: Readonly<Record<string, EmbeddedType>> = {
    ChargingTariffOffer: {
        what: 'charging tariff offer',
        owners: { ChargingStationOperator: 'chargingTariffOffers', EMobilityProvider: 'chargingTariffOffers' },
        id: freeId,
        changeable: [
            ...BASE_PROPERTIES,
            'chargingTariff',
            'discount',
            'EVSEGroupIds',
            'chargingStationGroupIds',
            'chargingPoolGroupIds',
            'chargingStationOperatorIds',
            'notBefore',
            'notAfter',
            'openingTimes',
            'sessions',
            'eMobilityProviderIds',
            'maxSessionsPerContract',
            'customData',
        ],
        timestamps: true,
        usage: KeyUsages.Tariffs,
        addNeeds: parentType =>
            parentType === 'ChargingStationOperator' ? 'ChargingStationOperator' : 'ChargingStationOperator or EMobilityProvider',
        inPlace: true,
    },

    GridConnectionPoint: {
        what: 'grid connection point',
        owners: { GridOperator: 'gridConnectionPoints' },
        id: freeId,
        changeable: [
            'name',
            'description',
            'address',
            'geoLocation',
            'voltageLevel',
            'connectionType',
            'nominalVoltage',
            'nominalFrequency',
            'contractedImportPower',
            'contractedExportPower',
            'contractedImportApparentPower',
            'contractedExportApparentPower',
            'connectionAgreementId',
            'networkLocationId',
            'marketLocationIds',
            'meteringLocationIds',
            'energyMeter',
            'maintainedBy',
            'customData',
        ],
        timestamps: false,
        usage: KeyUsages.Infrastructure,
        addNeeds: () => 'GridOperator',
        inPlace: true,
    },

    ParkingGarage: parking('parking garage', 'parkingGarages', [
        ...BASE_PROPERTIES,
        'address',
        'geoLocation',
        'chargingStationIds',
        'openingTimes',
        'images',
        'parkingProductIds',
        'customData',
    ]),
    ParkingSpace: parking(
        'parking space',
        'parkingSpaces',
        [...BASE_PROPERTIES, ...PARKING_SPACE_PROPERTIES, 'apdsReference', 'templateIds', 'customData'],
        {
            owners: { ParkingOperator: 'parkingSpaces', ChargingStationOperator: 'parkingSpaces' },
            addNeeds: parentType =>
                parentType === 'ChargingStationOperator'
                    ? 'ChargingStationOperator'
                    : 'ParkingOperator or ChargingStationOperator',
        },
    ),
    ParkingSensor: parking('parking sensor', 'parkingSensors', [
        ...BASE_PROPERTIES,
        'geoLocation',
        'chargingStationIds',
        'customData',
    ]),
    ParkingSpaceTemplate: parking('parking space template', 'parkingSpaceTemplates', [
        ...BASE_PROPERTIES,
        'parkingProductIds',
        'customData',
        ...PARKING_SPACE_PROPERTIES,
    ]),
    ParkingSpaceGroup: parking('parking space group', 'parkingSpaceGroups', [
        ...BASE_PROPERTIES,
        'parkingSpaceIds',
        'customData',
    ]),
    ParkingProduct: parking(
        'parking product',
        'parkingProducts',
        ['name', 'description', 'minDuration', 'stopParkingAfterTime', 'customData'],
        {
            id: caseId,
            timestamps: false,
        },
    ),
};

/** The groups of e-mobility providers, of the entity types of the groups of charging station operators (`ProviderGroupKind`). */
export const PROVIDER_GROUP_TYPES: Readonly<Record<string, EmbeddedType>> = {
    EVSEGroup: providerGroup('EVSE group', 'EVSEGroups', evseGroupId, 'EVSEIds'),
    ChargingStationGroup: providerGroup('charging station group', 'chargingStationGroups', stationGroupId, 'chargingStationIds'),
    ChargingPoolGroup: providerGroup('charging pool group', 'chargingPoolGroups', poolGroupId, 'chargingPoolIds'),
};

/** Charging tariffs, templates and groups: children of their charging station operator itself. */
export const OPERATOR_CHILD_ARRAYS: Readonly<Record<string, string>> = {
    ChargingTariff: 'chargingTariffs',
    EVSETemplate: 'EVSETemplates',
    ChargingStationTemplate: 'chargingStationTemplates',
    ChargingPoolTemplate: 'chargingPoolTemplates',
    ChargingTariffTemplate: 'chargingTariffTemplates',
    EVSEGroup: 'EVSEGroups',
    ChargingStationGroup: 'chargingStationGroups',
    ChargingPoolGroup: 'chargingPoolGroups',
    ChargingTariffGroup: 'chargingTariffGroups',
};

/** What a signing key of a charging station operator must be allowed to sign, to change an entity of this type (4.1). */
export const TARIFF_TYPES = new Set(['ChargingTariff', 'ChargingTariffTemplate', 'ChargingTariffGroup', 'ChargingTariffOffer']);

export const INFRASTRUCTURE_TYPES = new Set([...Object.keys(OPERATOR_CHILD_ARRAYS), 'ChargingPool', 'ChargingStation', 'EVSE']);

/**
 * The identification of each kind of infrastructure, as its C# type reads it (`ChargingPool_Id`, …): the operator it names,
 * and which other spellings equal it, e.g. `DEGEFP1` and `DE*GEF*P1`.
 */
export const INFRASTRUCTURE_IDS: Readonly<Record<string, (given: string) => Id | undefined>> = {
    ChargingPool: poolId,
    ChargingStation: stationId,
    EVSE: evseId,
    ChargingTariff: tariffId,
    EVSEGroup: evseGroupId,
    ChargingStationGroup: stationGroupId,
    ChargingPoolGroup: poolGroupId,
    ChargingTariffGroup: tariffGroupId,
    EVSETemplate: evseTemplateId,
    ChargingStationTemplate: stationTemplateId,
    ChargingPoolTemplate: poolTemplateId,
    ChargingTariffTemplate: tariffTemplateId,
};

/** The identification of the charging station operator an identification of infrastructure names, e.g. `DE*GEF` of `DEGEFP1`. */
export function operatorIdOf(entityType: string, entityId: string): string | undefined {
    const id = INFRASTRUCTURE_IDS[entityType]?.(entityId);
    return id === undefined ? undefined : operatorOfId(id);
}

/** The properties of a charging pool a charging pool template can give its members (`ChargingPoolTemplatePoolProperties`). */
const POOL_TEMPLATE_PROPERTIES = [
    'dataLicenses',
    'address',
    'geoLocation',
    'parkingType',
    'accessibility',
    'hotline',
    'webPaymentURL',
    'gridConnectionPointId',
    'brands',
    'openingTimes',
    'energyMix',
    'images',
    'timeZone',
    'facilities',
    'paymentOptions',
    'authenticationModes',
    'uiFeatures',
    'features',
    'locationLanguages',
    'entranceAddress',
    'entranceLocation',
    'exitAddress',
    'exitLocation',
    'arrivalInstructions',
    'chargingWhenClosed',
    'parkingRestrictions',
    'relatedLocations',
    'services',
    'assistanceServiceDetails',
    'standards',
    'nutsCodes',
];

/** The properties of a charging station a charging station template can give its members (`ChargingStationTemplateStationProperties`). */
const STATION_TEMPLATE_PROPERTIES = [
    'physicalReference',
    'address',
    'geoLocation',
    'hotline',
    'webPaymentURL',
    'manufacturerId',
    'modelId',
    'modelURL',
    'hardwareRevision',
    'firmwareVersion',
    'transparencySoftwareStatus',
    'signatureMethods',
    'brands',
    'openingTimes',
    'images',
    'vehicleTypes',
    'euVehicleCategories',
    'accessibility',
    'features',
    'calibrationInfo',
    'certificationInfo',
    'maxPower',
    'parkingSpaceIds',
    'certificateIds',
];

/** The properties of an EVSE an EVSE template can give its members (`EVSETemplateEVSEProperties`). */
const EVSE_TEMPLATE_PROPERTIES = [
    'physicalReference',
    'currentTypes',
    'chargingModes',
    'maxVoltage',
    'maxCurrent',
    'maxPower',
    'chargingConnectors',
    'brands',
    'images',
    'geoLocation',
    'maxReservationDuration',
    'reachDistance',
    'operationTimeout',
    'extendedOperationTimeout',
    'standards',
    'floorLevel',
    'acceptedEMobilityProviderIds',
];

/** The properties of a charging tariff a charging tariff template can give its members (`ChargingTariffTemplateTariffProperties`). */
const TARIFF_TEMPLATE_PROPERTIES = [
    'currency',
    'tariffType',
    'tariffURL',
    'elements',
    'minPrice',
    'maxPrice',
    'paymentMeans',
    'paymentBrands',
    'validFrom',
    'validUntil',
    'energyMix',
];

/**
 * The infrastructure of a charging station operator a change set can update or remove the properties of, as WWCP_POI3
 * names it, and those properties (RoamingNetwork.InfrastructureChanges.cs): never its identification, timestamps or
 * children, e.g. the charging stations of a charging pool, which are changed on their own.
 */
export const INFRASTRUCTURE: Readonly<Record<string, { readonly what: string; readonly changeable: readonly string[] }>> = {
    ChargingPool: {
        what: 'charging pool',
        changeable: [...BASE_PROPERTIES, ...POOL_TEMPLATE_PROPERTIES, 'energyMeters', 'templateIds', 'customData'],
    },
    ChargingStation: {
        what: 'charging station',
        changeable: [
            ...BASE_PROPERTIES,
            ...STATION_TEMPLATE_PROPERTIES,
            'serialNumber',
            'publicKeys',
            'energyMeters',
            'templateIds',
            'customData',
        ],
    },
    EVSE: {
        what: 'EVSE',
        changeable: [
            ...BASE_PROPERTIES,
            ...EVSE_TEMPLATE_PROPERTIES,
            'energyMeter',
            'chargingTariffIds',
            'iso15118Certificate',
            'templateIds',
            'customData',
        ],
    },
    ChargingTariff: {
        what: 'charging tariff',
        changeable: [...BASE_PROPERTIES, ...TARIFF_TEMPLATE_PROPERTIES, 'templateIds', 'customData'],
    },
    EVSEGroup: { what: 'EVSE group', changeable: [...BASE_PROPERTIES, 'EVSEIds', 'customData'] },
    ChargingStationGroup: {
        what: 'charging station group',
        changeable: [...BASE_PROPERTIES, 'chargingStationIds', 'customData'],
    },
    ChargingPoolGroup: { what: 'charging pool group', changeable: [...BASE_PROPERTIES, 'chargingPoolIds', 'customData'] },
    ChargingTariffGroup: { what: 'charging tariff group', changeable: [...BASE_PROPERTIES, 'chargingTariffIds', 'customData'] },
    EVSETemplate: {
        what: 'EVSE template',
        changeable: [...BASE_PROPERTIES, 'chargingTariffId', 'customData', ...EVSE_TEMPLATE_PROPERTIES],
    },
    ChargingStationTemplate: {
        what: 'charging station template',
        changeable: [...BASE_PROPERTIES, 'chargingTariffId', 'customData', ...STATION_TEMPLATE_PROPERTIES],
    },
    ChargingPoolTemplate: {
        what: 'charging pool template',
        changeable: [...BASE_PROPERTIES, 'chargingTariffId', 'customData', ...POOL_TEMPLATE_PROPERTIES],
    },
    ChargingTariffTemplate: {
        what: 'charging tariff template',
        changeable: [...BASE_PROPERTIES, 'customData', ...TARIFF_TEMPLATE_PROPERTIES],
    },
};
