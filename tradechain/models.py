"""Domain models, roles, lifecycle stages, and tariff schedules for TradeChain."""

from enum import Enum
from typing import Dict, List


class ActorRole(str, Enum):
    IMPORTER = "IMPORTER"
    CLEARING_AGENT = "CLEARING_AGENT"
    SHIPPING_LINE = "SHIPPING_LINE"
    PORT_AUTHORITY = "PORT_AUTHORITY"
    CUSTOMS = "CUSTOMS"
    BANK = "BANK"
    REGULATOR = "REGULATOR"


class CargoStage(str, Enum):
    REGISTERED = "REGISTERED"
    ARRIVAL = "ARRIVAL"
    DISCHARGE = "DISCHARGE"
    INSPECTION = "INSPECTION"
    RELEASE = "RELEASE"
    EXIT = "EXIT"


STAGE_ORDER: List[CargoStage] = [
    CargoStage.REGISTERED,
    CargoStage.ARRIVAL,
    CargoStage.DISCHARGE,
    CargoStage.INSPECTION,
    CargoStage.RELEASE,
    CargoStage.EXIT,
]


class DocumentType(str, Enum):
    BILL_OF_LADING = "BILL_OF_LADING"
    COMMERCIAL_INVOICE = "COMMERCIAL_INVOICE"
    PACKING_LIST = "PACKING_LIST"
    CERTIFICATE_OF_ORIGIN = "CERTIFICATE_OF_ORIGIN"


REQUIRED_DOCUMENTS: List[DocumentType] = [
    DocumentType.BILL_OF_LADING,
    DocumentType.COMMERCIAL_INVOICE,
    DocumentType.PACKING_LIST,
    DocumentType.CERTIFICATE_OF_ORIGIN,
]


class ApprovalStep(str, Enum):
    SHIPPING_MANIFEST = "SHIPPING_MANIFEST"
    PORT_DISCHARGE = "PORT_DISCHARGE"
    REGULATORY_INSPECTION = "REGULATORY_INSPECTION"
    CUSTOMS_ASSESSMENT = "CUSTOMS_ASSESSMENT"
    BANK_PAYMENT = "BANK_PAYMENT"
    CUSTOMS_RELEASE = "CUSTOMS_RELEASE"


APPROVAL_SEQUENCE: List[Dict[str, str]] = [
    {
        "step": ApprovalStep.SHIPPING_MANIFEST.value,
        "role": ActorRole.SHIPPING_LINE.value,
        "label": "Shipping Line Manifest & Arrival",
    },
    {
        "step": ApprovalStep.PORT_DISCHARGE.value,
        "role": ActorRole.PORT_AUTHORITY.value,
        "label": "Port Authority Discharge Confirmation",
    },
    {
        "step": ApprovalStep.REGULATORY_INSPECTION.value,
        "role": ActorRole.REGULATOR.value,
        "label": "Standards & Health Inspection",
    },
    {
        "step": ApprovalStep.CUSTOMS_ASSESSMENT.value,
        "role": ActorRole.CUSTOMS.value,
        "label": "Customs Valuation & Duty Assessment",
    },
    {
        "step": ApprovalStep.BANK_PAYMENT.value,
        "role": ActorRole.BANK.value,
        "label": "Bank Duty Payment Settlement",
    },
    {
        "step": ApprovalStep.CUSTOMS_RELEASE.value,
        "role": ActorRole.CUSTOMS.value,
        "label": "Customs Final Release Authorization",
    },
]


# Consortium MSP organizations mapped to Hyperledger-style peers/identities
ACTORS_DIRECTORY: Dict[str, Dict[str, str]] = {
    "IMP-001": {
        "actor_id": "IMP-001",
        "name": "EastAfrica Imports Ltd",
        "role": ActorRole.IMPORTER.value,
        "org": "ImporterMSP",
        "peer": "peer0.importer.tradechain.net",
    },
    "IMP-RISK-99": {
        "actor_id": "IMP-RISK-99",
        "name": "ShadowFreight Trading Co",
        "role": ActorRole.IMPORTER.value,
        "org": "ImporterMSP",
        "peer": "peer1.importer.tradechain.net",
    },
    "AGT-001": {
        "actor_id": "AGT-001",
        "name": "Apex Clearing & Forwarding",
        "role": ActorRole.CLEARING_AGENT.value,
        "org": "ClearingAgentMSP",
        "peer": "peer0.agent.tradechain.net",
    },
    "SHP-001": {
        "actor_id": "SHP-001",
        "name": "Maersk / Horizon Shipping Line",
        "role": ActorRole.SHIPPING_LINE.value,
        "org": "ShippingLineMSP",
        "peer": "peer0.shipping.tradechain.net",
    },
    "PRT-001": {
        "actor_id": "PRT-001",
        "name": "Mombasa Port Authority",
        "role": ActorRole.PORT_AUTHORITY.value,
        "org": "PortAuthorityMSP",
        "peer": "peer0.port.tradechain.net",
    },
    "CST-001": {
        "actor_id": "CST-001",
        "name": "National Customs Authority",
        "role": ActorRole.CUSTOMS.value,
        "org": "CustomsMSP",
        "peer": "peer0.customs.tradechain.net",
    },
    "BNK-001": {
        "actor_id": "BNK-001",
        "name": "Trade Settlement Bank",
        "role": ActorRole.BANK.value,
        "org": "BankMSP",
        "peer": "peer0.bank.tradechain.net",
    },
    "REG-001": {
        "actor_id": "REG-001",
        "name": "Bureau of Standards & Port Health",
        "role": ActorRole.REGULATOR.value,
        "org": "RegulatorMSP",
        "peer": "peer0.regulator.tradechain.net",
    },
}


# HS Code Tariff Table: prefix -> (category, import_duty_rate, vat_rate, excise_rate, regulated)
HS_TARIFF_SCHEDULE: Dict[str, Dict[str, object]] = {
    "84": {"category": "Machinery & Industrial Equipment", "duty_rate": 0.10, "vat_rate": 0.16, "excise_rate": 0.00, "regulated": False},
    "85": {"category": "Electronics & Electrical Goods", "duty_rate": 0.20, "vat_rate": 0.16, "excise_rate": 0.05, "regulated": True},
    "30": {"category": "Pharmaceuticals & Medical Supplies", "duty_rate": 0.00, "vat_rate": 0.00, "excise_rate": 0.00, "regulated": True},
    "87": {"category": "Vehicles & Automotive Parts", "duty_rate": 0.25, "vat_rate": 0.16, "excise_rate": 0.10, "regulated": True},
    "10": {"category": "Cereals & Agricultural Produce", "duty_rate": 0.15, "vat_rate": 0.00, "excise_rate": 0.00, "regulated": True},
    "61": {"category": "Textiles & Apparel", "duty_rate": 0.25, "vat_rate": 0.16, "excise_rate": 0.00, "regulated": False},
    "27": {"category": "Mineral Fuels & Chemicals", "duty_rate": 0.12, "vat_rate": 0.16, "excise_rate": 0.05, "regulated": True},
}

DEFAULT_TARIFF = {
    "category": "General Merchandise",
    "duty_rate": 0.15,
    "vat_rate": 0.16,
    "excise_rate": 0.00,
    "regulated": False,
}

# Known repeat offenders for automated risk flagging
REPEAT_OFFENDER_IDS = {"IMP-RISK-99"}
HIGH_RISK_ORIGINS = {"HIGH-RISK-ZONE", "SANCTIONED-PORT"}
