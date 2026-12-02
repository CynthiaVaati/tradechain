"""Automated verification tests for TradeChain smart contracts, ledger, and API."""

import pytest

from app import create_app
from tradechain.contracts import SmartContractError, TradeChainContracts
from tradechain.ledger import PermissionedLedger
from tradechain.models import ApprovalStep, CargoStage, DocumentType
from tradechain.storage import OffChainStorage


@pytest.fixture()
def env(tmp_path):
    db_file = tmp_path / "test_tradechain.db"
    storage_dir = tmp_path / "offchain"
    ledger = PermissionedLedger(db_path=str(db_file))
    storage = OffChainStorage(base_dir=str(storage_dir))
    contracts = TradeChainContracts(ledger=ledger, storage=storage)
    return contracts, ledger, storage


@pytest.fixture()
def client(tmp_path):
    app = create_app(
        db_path=str(tmp_path / "api_tradechain.db"),
        storage_dir=str(tmp_path / "api_offchain"),
        seed=True,
    )
    app.config["TESTING"] = True
    return app.test_client()


def test_full_end_to_end_clearance_and_exit(env):
    contracts, ledger, _ = env
    c = contracts.create_consignment(
        actor_id="AGT-001",
        description="Industrial Water Pumps",
        hs_code="8413",
        declared_value_usd=20000.0,
        weight_kg=1500.0,
        origin_country="DE",
        container_id="MSKU-111222",
    )
    cid = c["consignment_id"]

    for dtype, text in [
        (DocumentType.BILL_OF_LADING.value, b"BOL-100"),
        (DocumentType.COMMERCIAL_INVOICE.value, b"INV-100"),
        (DocumentType.PACKING_LIST.value, b"PKG-100"),
        (DocumentType.CERTIFICATE_OF_ORIGIN.value, b"COO-100"),
    ]:
        contracts.register_document("AGT-001", cid, dtype, f"{dtype}.txt", text)

    contracts.approve_step("SHP-001", cid, ApprovalStep.SHIPPING_MANIFEST.value)
    contracts.approve_step("PRT-001", cid, ApprovalStep.PORT_DISCHARGE.value)
    contracts.approve_step("REG-001", cid, ApprovalStep.REGULATORY_INSPECTION.value)
    assessed = contracts.approve_step("CST-001", cid, ApprovalStep.CUSTOMS_ASSESSMENT.value)

    # HS 84: 10% duty (2000) + 16% VAT on 22000 (3520) + $50 inspection fee = 5570.00
    assert assessed["duty_assessment"]["total_payable_usd"] == 5570.0

    # Payment gate: cannot release before Bank confirms payment
    with pytest.raises(SmartContractError):
        contracts.approve_step("CST-001", cid, ApprovalStep.CUSTOMS_RELEASE.value)

    contracts.confirm_payment("BNK-001", cid, 5570.0, "REF-TX-01")
    released = contracts.approve_step("CST-001", cid, ApprovalStep.CUSTOMS_RELEASE.value)
    assert released["stage"] == CargoStage.RELEASE.value
    assert released["release_pass"] is not None

    exited = contracts.advance_stage("PRT-001", cid, CargoStage.EXIT.value, "Gate 1 exited")
    assert exited["stage"] == CargoStage.EXIT.value
    assert ledger.verify_chain()["valid"] is True


def test_rbac_and_sequential_workflow_enforcement(env):
    contracts, ledger, _ = env
    # Bank cannot create a consignment
    with pytest.raises(SmartContractError) as exc:
        contracts.create_consignment("BNK-001", "Laptops", "8517", 10000, 100, "US", "CNTR-1")
    assert exc.value.status_code == 403

    c = contracts.create_consignment("IMP-001", "Textiles", "6109", 10000, 500, "IN", "CNTR-2")
    cid = c["consignment_id"]

    # Port authority cannot skip Shipping Line manifest sign-off
    with pytest.raises(SmartContractError):
        contracts.approve_step("PRT-001", cid, ApprovalStep.PORT_DISCHARGE.value)

    audit = ledger.get_audit_trail()
    assert any(e["status"] == "ACCESS_DENIED" for e in audit)


def test_document_tamper_and_duplicate_detection(env):
    contracts, _, storage = env
    c1 = contracts.create_consignment("IMP-001", "Cargo A", "8402", 15000, 800, "DE", "C-A")
    c2 = contracts.create_consignment("IMP-001", "Cargo B", "8402", 15000, 800, "DE", "C-B")

    payload = b"UNIQUE_INVOICE_CONTENT_999"
    updated = contracts.register_document(
        "AGT-001", c1["consignment_id"], DocumentType.COMMERCIAL_INVOICE.value, "inv.txt", payload
    )
    blob_key = updated["documents"][DocumentType.COMMERCIAL_INVOICE.value]["blob_key"]

    # Duplicate document hash blocked on second consignment
    with pytest.raises(SmartContractError) as dup_exc:
        contracts.register_document(
            "AGT-001", c2["consignment_id"], DocumentType.COMMERCIAL_INVOICE.value, "inv_copy.txt", payload
        )
    assert dup_exc.value.status_code == 409

    # Valid before tampering
    v1 = contracts.verify_document("CST-001", c1["consignment_id"], DocumentType.COMMERCIAL_INVOICE.value)
    assert v1["valid"] is True

    # Mutate off-chain file -> hash mismatch detected
    assert storage.simulate_tamper(blob_key) is True
    v2 = contracts.verify_document("CST-001", c1["consignment_id"], DocumentType.COMMERCIAL_INVOICE.value)
    assert v2["valid"] is False
    assert "TAMPER" in v2["detail"]


def test_risk_flagging_and_privacy_masking(env):
    contracts, _, _ = env
    c = contracts.create_consignment(
        actor_id="AGT-001",
        description="High-Risk Electronics",
        hs_code="8517",
        declared_value_usd=120000.0,
        weight_kg=1000.0,
        origin_country="HIGH-RISK-ZONE",
        container_id="RISK-1",
        importer_id="IMP-RISK-99",
    )
    # Mismatched commercial invoice
    updated = contracts.register_document(
        "AGT-001",
        c["consignment_id"],
        DocumentType.COMMERCIAL_INVOICE.value,
        "inv.txt",
        b"Invoice $60000",
        declared_doc_value_usd=60000.0,
    )
    assert updated["risk_level"] == "HIGH"
    assert updated["inspection_required"] is True
    assert any("Valuation mismatch" in f for f in updated["risk_flags"])

    # Port authority gets masked commercial value
    port_view = contracts.apply_privacy_view(updated, "PRT-001")
    assert port_view["declared_value_usd_masked"] is True
    assert "RESTRICTED" in port_view["declared_value_display"]

    customs_view = contracts.apply_privacy_view(updated, "CST-001")
    assert customs_view["declared_value_usd_masked"] is False


def test_ledger_tamper_detection_and_throughput(env):
    contracts, ledger, _ = env
    contracts.create_consignment("IMP-001", "Pumps", "8413", 10000, 500, "JP", "JP-1")
    assert ledger.verify_chain()["valid"] is True

    assert ledger.simulate_ledger_tamper(1) is True
    check = ledger.verify_chain()
    assert check["valid"] is False
    assert len(check["issues"]) >= 1

    assert ledger.repair_tamper_demo(1) is True
    assert ledger.verify_chain()["valid"] is True

    bench = contracts.run_throughput_benchmark(tx_count=30)
    assert bench["transactions_committed"] == 30
    assert bench["throughput_tps"] > 0
    assert bench["chain_integrity_after"] is True


def test_api_endpoints_and_seeded_data(client):
    r_dash = client.get("/api/dashboard")
    assert r_dash.status_code == 200
    dash = r_dash.get_json()
    assert dash["kpis"]["total_consignments"] == 4
    assert dash["kpis"]["ledger_valid"] is True

    r_qr = client.get("/api/consignments/TC-2026-8801/qr")
    assert r_qr.status_code == 200
    assert b"<svg" in r_qr.data

    r_sw = client.get("/api/single-window/lookup/TC-2026-8801")
    assert r_sw.status_code == 200
    assert r_sw.get_json()["stage"] == "EXIT"

    # RBAC failure via HTTP header
    r_deny = client.post(
        "/api/consignments/TC-2026-8802/payment",
        headers={"X-Actor-Id": "SHP-001"},
        json={"amount_usd": 150.0},
    )
    assert r_deny.status_code == 403


def test_iot_telemetry_and_cold_chain_alert(client):
    # Cold-chain pharma TC-2026-8802 breach (> 8C) triggers HIGH risk alert
    res = client.post(
        "/api/consignments/TC-2026-8802/iot",
        headers={"X-Actor-Id": "SHP-001"},
        json={"location": "Berth 7 Reefer Yard", "temperature_c": 14.5, "seal_status": "INTACT"},
    )
    assert res.status_code == 200
    c = res.get_json()["consignment"]
    assert c["risk_level"] == "HIGH"
    assert len(c["iot_telemetry"]) == 1
    assert c["iot_telemetry"][0]["alert_triggered"] is True

