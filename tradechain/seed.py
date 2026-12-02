"""Sample consignment seeder for TradeChain."""

from .contracts import TradeChainContracts
from .models import ApprovalStep, CargoStage, DocumentType


def seed_initial_data(contracts: TradeChainContracts) -> None:
    """Populate initial demo consignments if the world state is empty."""
    if contracts.ledger.list_consignments():
        return

    # 1. Fully cleared & exited consignment
    c1 = contracts.create_consignment(
        actor_id="AGT-001",
        consignment_id="TC-2026-8801",
        description="Industrial Solar Turbines & Generators",
        hs_code="8402",
        declared_value_usd=48500.00,
        weight_kg=4200.0,
        origin_country="DE",
        container_id="MSKU-904112",
        importer_id="IMP-001",
    )
    _upload_standard_docs(contracts, c1["consignment_id"], 48500.00, 4200.0)
    contracts.approve_step("SHP-001", c1["consignment_id"], ApprovalStep.SHIPPING_MANIFEST.value, "Vessel MV Horizon docked Berth 14")
    contracts.approve_step("PRT-001", c1["consignment_id"], ApprovalStep.PORT_DISCHARGE.value, "Container offloaded at Yard B2")
    contracts.approve_step("REG-001", c1["consignment_id"], ApprovalStep.REGULATORY_INSPECTION.value, "CE & safety certs verified")
    c1_assessed = contracts.approve_step("CST-001", c1["consignment_id"], ApprovalStep.CUSTOMS_ASSESSMENT.value, "HS 8402 tariff verified")
    contracts.confirm_payment("BNK-001", c1["consignment_id"], c1_assessed["duty_assessment"]["total_payable_usd"], "SWIFT-8801-OK")
    contracts.approve_step("CST-001", c1["consignment_id"], ApprovalStep.CUSTOMS_RELEASE.value, "All checks & payment settled")
    contracts.advance_stage("PRT-001", c1["consignment_id"], CargoStage.EXIT.value, "Gate 4 exit scan verified")

    # 2. Awaiting Bank Duty Payment
    c2 = contracts.create_consignment(
        actor_id="IMP-001",
        consignment_id="TC-2026-8802",
        description="Clinical Diagnostic & Cold-Chain Reagents",
        hs_code="3004",
        declared_value_usd=72000.00,
        weight_kg=950.0,
        origin_country="CH",
        container_id="HLCU-441209",
        importer_id="IMP-001",
    )
    _upload_standard_docs(contracts, c2["consignment_id"], 72000.00, 950.0)
    contracts.approve_step("SHP-001", c2["consignment_id"], ApprovalStep.SHIPPING_MANIFEST.value, "Reefer manifest confirmed")
    contracts.approve_step("PRT-001", c2["consignment_id"], ApprovalStep.PORT_DISCHARGE.value, "Priority cold-storage berth")
    contracts.approve_step("REG-001", c2["consignment_id"], ApprovalStep.REGULATORY_INSPECTION.value, "Port Health cold-chain pass")
    contracts.approve_step("CST-001", c2["consignment_id"], ApprovalStep.CUSTOMS_ASSESSMENT.value, "Medical exemption applied; inspection fee due")

    # 3. High-Risk Flagged Consignment (Valuation mismatch + repeat offender + regulated HS)
    c3 = contracts.create_consignment(
        actor_id="AGT-001",
        consignment_id="TC-2026-8803",
        description="Smartphones & High-Capacity Lithium Modules",
        hs_code="8517",
        declared_value_usd=135000.00,
        weight_kg=1800.0,
        origin_country="HIGH-RISK-ZONE",
        container_id="CMAU-772310",
        importer_id="IMP-RISK-99",
    )
    contracts.register_document(
        "SHP-001", c3["consignment_id"], DocumentType.BILL_OF_LADING.value,
        "bol_8803.txt", b"B/L CMAU-772310 | Consignee: ShadowFreight Trading Co | 1800kg",
    )
    # Intentionally mismatched commercial invoice value ($98,000 vs $135,000 declared)
    contracts.register_document(
        "AGT-001", c3["consignment_id"], DocumentType.COMMERCIAL_INVOICE.value,
        "inv_8803.txt", b"Commercial Invoice INV-8803 | Total CIF: $98,000.00 USD | Electronics",
        declared_doc_value_usd=98000.00,
    )
    contracts.register_document(
        "AGT-001", c3["consignment_id"], DocumentType.PACKING_LIST.value,
        "pkg_8803.txt", b"Packing List PKG-8803 | 120 cartons | Gross Weight: 2350kg",
        declared_doc_weight_kg=2350.0,
    )
    contracts.register_document(
        "AGT-001", c3["consignment_id"], DocumentType.CERTIFICATE_OF_ORIGIN.value,
        "coo_8803.txt", b"Certificate of Origin COO-8803 | Origin: HIGH-RISK-ZONE",
    )
    contracts.approve_step("SHP-001", c3["consignment_id"], ApprovalStep.SHIPPING_MANIFEST.value, "Manifest logged")
    contracts.approve_step("PRT-001", c3["consignment_id"], ApprovalStep.PORT_DISCHARGE.value, "Held in Red-Channel Inspection Bay")

    # 4. Early stage consignment (ready for live workflow demo)
    c4 = contracts.create_consignment(
        actor_id="AGT-001",
        consignment_id="TC-2026-8804",
        description="Commercial Vehicle Brake & Transmission Kits",
        hs_code="8708",
        declared_value_usd=34000.00,
        weight_kg=2600.0,
        origin_country="JP",
        container_id="ONEU-310945",
        importer_id="IMP-001",
    )
    contracts.register_document(
        "SHP-001", c4["consignment_id"], DocumentType.BILL_OF_LADING.value,
        "bol_8804.txt", b"B/L ONEU-310945 | Consignee: EastAfrica Imports Ltd | 2600kg",
    )
    contracts.register_document(
        "AGT-001", c4["consignment_id"], DocumentType.COMMERCIAL_INVOICE.value,
        "inv_8804.txt", b"Commercial Invoice INV-8804 | Total CIF: $34,000.00 USD | Auto Parts",
        declared_doc_value_usd=34000.00,
    )


def _upload_standard_docs(
    contracts: TradeChainContracts,
    consignment_id: str,
    value_usd: float,
    weight_kg: float,
) -> None:
    contracts.register_document(
        "SHP-001",
        consignment_id,
        DocumentType.BILL_OF_LADING.value,
        f"bol_{consignment_id}.txt",
        f"Bill of Lading for {consignment_id} | Weight {weight_kg}kg".encode("utf-8"),
    )
    contracts.register_document(
        "AGT-001",
        consignment_id,
        DocumentType.COMMERCIAL_INVOICE.value,
        f"invoice_{consignment_id}.txt",
        f"Commercial Invoice for {consignment_id} | CIF USD {value_usd:.2f}".encode("utf-8"),
        declared_doc_value_usd=value_usd,
    )
    contracts.register_document(
        "AGT-001",
        consignment_id,
        DocumentType.PACKING_LIST.value,
        f"packing_{consignment_id}.txt",
        f"Packing List for {consignment_id} | Gross Weight {weight_kg}kg".encode("utf-8"),
        declared_doc_weight_kg=weight_kg,
    )
    contracts.register_document(
        "AGT-001",
        consignment_id,
        DocumentType.CERTIFICATE_OF_ORIGIN.value,
        f"coo_{consignment_id}.txt",
        f"Certificate of Origin for {consignment_id} | Verified Chamber Stamp".encode("utf-8"),
    )
