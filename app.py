"""Flask backend API and web dashboard server for TradeChain."""

import hashlib
import os
from typing import Any, Dict

from flask import Flask, Response, jsonify, render_template, request
from flask_cors import CORS

from tradechain.contracts import SmartContractError, TradeChainContracts
from tradechain.ledger import PermissionedLedger
from tradechain.models import ACTORS_DIRECTORY, APPROVAL_SEQUENCE, CargoStage, DocumentType, HS_TARIFF_SCHEDULE
from tradechain.seed import seed_initial_data
from tradechain.storage import OffChainStorage


def create_app(
    db_path: str = "data/tradechain.db",
    storage_dir: str = "offchain_storage",
    seed: bool = True,
) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    CORS(app)

    ledger = PermissionedLedger(db_path=db_path)
    storage = OffChainStorage(base_dir=storage_dir)
    contracts = TradeChainContracts(ledger=ledger, storage=storage)

    if seed:
        seed_initial_data(contracts)

    app.config["TRADECHAIN_CONTRACTS"] = contracts

    def get_actor_id() -> str:
        return (
            request.headers.get("X-Actor-Id")
            or request.args.get("actor_id")
            or "CST-001"
        )

    @app.errorhandler(SmartContractError)
    def handle_contract_error(err: SmartContractError):
        return jsonify({"error": err.message, "status_code": err.status_code}), err.status_code

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/actors", methods=["GET"])
    def list_actors():
        return jsonify(
            {
                "actors": list(ACTORS_DIRECTORY.values()),
                "approval_sequence": APPROVAL_SEQUENCE,
                "document_types": [d.value for d in DocumentType],
                "stages": [s.value for s in CargoStage],
                "tariffs": HS_TARIFF_SCHEDULE,
            }
        )

    @app.route("/api/consignments", methods=["GET"])
    def list_consignments():
        actor_id = get_actor_id()
        items = ledger.list_consignments()
        scoped = [contracts.apply_privacy_view(c, actor_id) for c in items]
        return jsonify({"consignments": scoped, "viewer_actor_id": actor_id})

    @app.route("/api/consignments", methods=["POST"])
    def create_consignment():
        actor_id = get_actor_id()
        data: Dict[str, Any] = request.get_json(silent=True) or {}
        required = ["description", "hs_code", "declared_value_usd", "weight_kg", "origin_country", "container_id"]
        missing = [k for k in required if k not in data or data[k] in (None, "")]
        if missing:
            return jsonify({"error": f"Missing required fields: {missing}"}), 400

        consignment = contracts.create_consignment(
            actor_id=actor_id,
            description=str(data["description"]),
            hs_code=str(data["hs_code"]),
            declared_value_usd=float(data["declared_value_usd"]),
            weight_kg=float(data["weight_kg"]),
            origin_country=str(data["origin_country"]),
            container_id=str(data["container_id"]),
            importer_id=data.get("importer_id"),
            consignment_id=data.get("consignment_id"),
        )
        return jsonify({"consignment": contracts.apply_privacy_view(consignment, actor_id)}), 201

    @app.route("/api/consignments/<consignment_id>", methods=["GET"])
    def get_consignment(consignment_id: str):
        actor_id = get_actor_id()
        c = contracts._get_consignment_or_404(consignment_id)
        return jsonify({"consignment": contracts.apply_privacy_view(c, actor_id)})

    @app.route("/api/consignments/<consignment_id>/documents", methods=["POST"])
    def upload_document(consignment_id: str):
        actor_id = get_actor_id()
        if request.content_type and "multipart/form-data" in request.content_type:
            doc_type = request.form.get("doc_type", "")
            uploaded = request.files.get("file")
            if not uploaded:
                return jsonify({"error": "No file uploaded in multipart request"}), 400
            filename = uploaded.filename or f"{doc_type.lower()}.bin"
            content_bytes = uploaded.read()
            val = request.form.get("declared_doc_value_usd")
            wt = request.form.get("declared_doc_weight_kg")
            doc_val = float(val) if val not in (None, "") else None
            doc_wt = float(wt) if wt not in (None, "") else None
        else:
            data = request.get_json(silent=True) or {}
            doc_type = str(data.get("doc_type", ""))
            filename = str(data.get("filename") or f"{doc_type.lower()}.txt")
            content_text = str(data.get("content", ""))
            if not content_text:
                return jsonify({"error": "Document content cannot be empty"}), 400
            content_bytes = content_text.encode("utf-8")
            val = data.get("declared_doc_value_usd")
            wt = data.get("declared_doc_weight_kg")
            doc_val = float(val) if val not in (None, "") else None
            doc_wt = float(wt) if wt not in (None, "") else None

        updated = contracts.register_document(
            actor_id=actor_id,
            consignment_id=consignment_id,
            doc_type=doc_type,
            filename=filename,
            content_bytes=content_bytes,
            declared_doc_value_usd=doc_val,
            declared_doc_weight_kg=doc_wt,
        )
        return jsonify({"consignment": contracts.apply_privacy_view(updated, actor_id)})

    @app.route("/api/consignments/<consignment_id>/documents/<doc_type>/verify", methods=["POST"])
    def verify_document(consignment_id: str, doc_type: str):
        actor_id = get_actor_id()
        candidate_bytes = None
        if request.content_type and "multipart/form-data" in request.content_type:
            f = request.files.get("file")
            if f:
                candidate_bytes = f.read()
        else:
            data = request.get_json(silent=True) or {}
            if "content" in data and data["content"] is not None:
                candidate_bytes = str(data["content"]).encode("utf-8")

        result = contracts.verify_document(
            actor_id=actor_id,
            consignment_id=consignment_id,
            doc_type=doc_type,
            candidate_bytes=candidate_bytes,
        )
        return jsonify(result)

    @app.route("/api/consignments/<consignment_id>/duty", methods=["POST"])
    def calculate_duty(consignment_id: str):
        actor_id = get_actor_id()
        updated = contracts.calculate_duty(actor_id=actor_id, consignment_id=consignment_id)
        return jsonify({"consignment": contracts.apply_privacy_view(updated, actor_id)})

    @app.route("/api/consignments/<consignment_id>/payment", methods=["POST"])
    def confirm_payment(consignment_id: str):
        actor_id = get_actor_id()
        data = request.get_json(silent=True) or {}
        if "amount_usd" not in data:
            return jsonify({"error": "amount_usd is required"}), 400
        updated = contracts.confirm_payment(
            actor_id=actor_id,
            consignment_id=consignment_id,
            amount_usd=float(data["amount_usd"]),
            payment_reference=data.get("reference"),
        )
        return jsonify({"consignment": contracts.apply_privacy_view(updated, actor_id)})

    @app.route("/api/consignments/<consignment_id>/approve", methods=["POST"])
    def approve_step(consignment_id: str):
        actor_id = get_actor_id()
        data = request.get_json(silent=True) or {}
        step_name = str(data.get("step", ""))
        notes = str(data.get("notes", ""))
        decision = str(data.get("decision", "APPROVED")).upper()
        updated = contracts.approve_step(
            actor_id=actor_id,
            consignment_id=consignment_id,
            step_name=step_name,
            notes=notes,
            decision=decision,
        )
        return jsonify({"consignment": contracts.apply_privacy_view(updated, actor_id)})

    @app.route("/api/consignments/<consignment_id>/stage", methods=["POST"])
    def advance_stage(consignment_id: str):
        actor_id = get_actor_id()
        data = request.get_json(silent=True) or {}
        target_stage = str(data.get("stage", ""))
        note = str(data.get("note", ""))
        updated = contracts.advance_stage(
            actor_id=actor_id,
            consignment_id=consignment_id,
            target_stage=target_stage,
            note=note,
        )
        return jsonify({"consignment": contracts.apply_privacy_view(updated, actor_id)})

    @app.route("/api/consignments/<consignment_id>/iot", methods=["POST"])
    def record_iot(consignment_id: str):
        actor_id = get_actor_id()
        data = request.get_json(silent=True) or {}
        if "location" not in data or "temperature_c" not in data:
            return jsonify({"error": "location and temperature_c are required"}), 400
        updated = contracts.record_iot_telemetry(
            actor_id=actor_id,
            consignment_id=consignment_id,
            location=str(data["location"]),
            temperature_c=float(data["temperature_c"]),
            seal_status=str(data.get("seal_status", "INTACT")),
        )
        return jsonify({"consignment": contracts.apply_privacy_view(updated, actor_id)})

    @app.route("/api/consignments/<consignment_id>/qr", methods=["GET"])
    def gate_pass_qr(consignment_id: str):
        """Generate a deterministic SVG QR matrix for cargo gate-pass tracking."""
        c = contracts._get_consignment_or_404(consignment_id)
        token = (c.get("release_pass") or {}).get("verification_token") or c["consignment_id"]
        digest = hashlib.sha256(f"{c['consignment_id']}:{token}:{c['stage']}".encode()).digest()

        size = 21
        cell = 6
        pad = 12
        total_px = size * cell + pad * 2
        rects = []
        for r in range(size):
            for col in range(size):
                # Finder squares at 3 corners
                in_tl = r < 7 and col < 7
                in_tr = r < 7 and col >= size - 7
                in_bl = r >= size - 7 and col < 7
                if in_tl or in_tr or in_bl:
                    lr = r if r < 7 else r - (size - 7)
                    lc = col if col < 7 else col - (size - 7)
                    dark = (
                        lr in (0, 6)
                        or lc in (0, 6)
                        or (2 <= lr <= 4 and 2 <= lc <= 4)
                    )
                else:
                    byte_idx = (r * size + col) % len(digest)
                    bit = (digest[byte_idx] >> ((r + col) % 8)) & 1
                    dark = bit == 1
                if dark:
                    rects.append(
                        f'<rect x="{pad + col * cell}" y="{pad + r * cell}" width="{cell}" height="{cell}" fill="#0f172a"/>'
                    )

        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_px}" height="{total_px}" '
            f'viewBox="0 0 {total_px} {total_px}">'
            f'<rect width="100%" height="100%" fill="#ffffff" rx="8"/>'
            + "".join(rects)
            + "</svg>"
        )
        return Response(svg, mimetype="image/svg+xml")

    @app.route("/api/ledger/blocks", methods=["GET"])
    def get_blocks():
        limit = int(request.args.get("limit", 50))
        return jsonify({"blocks": ledger.get_blocks(limit=limit)})

    @app.route("/api/ledger/verify", methods=["GET"])
    def verify_ledger():
        return jsonify(ledger.verify_chain())

    @app.route("/api/audit", methods=["GET"])
    def get_audit():
        cid = request.args.get("consignment_id")
        limit = int(request.args.get("limit", 150))
        return jsonify({"events": ledger.get_audit_trail(consignment_id=cid, limit=limit)})

    @app.route("/api/dashboard", methods=["GET"])
    def get_dashboard():
        return jsonify(contracts.compute_dashboard_metrics())

    @app.route("/api/evaluation/throughput", methods=["POST"])
    def benchmark_throughput():
        data = request.get_json(silent=True) or {}
        tx_count = int(data.get("tx_count", 50))
        return jsonify(contracts.run_throughput_benchmark(tx_count=tx_count))

    @app.route("/api/evaluation/tamper-doc", methods=["POST"])
    def evaluate_tamper_doc():
        data = request.get_json(silent=True) or {}
        cid = str(data.get("consignment_id", ""))
        doc_type = str(data.get("doc_type", ""))
        c = contracts._get_consignment_or_404(cid)
        doc = c["documents"].get(doc_type)
        if not doc:
            return jsonify({"error": f"Document {doc_type} not found on {cid}"}), 404
        ok = storage.simulate_tamper(doc["blob_key"])
        if not ok:
            return jsonify({"error": "Off-chain blob could not be tampered"}), 400
        verify_res = contracts.verify_document(get_actor_id(), cid, doc_type)
        return jsonify({"tamper_simulated": True, "verification": verify_res})

    @app.route("/api/evaluation/tamper-ledger", methods=["POST"])
    def evaluate_tamper_ledger():
        data = request.get_json(silent=True) or {}
        action = str(data.get("action", "tamper"))
        block_index = int(data.get("block_index", 1))
        if action == "repair":
            ledger.repair_tamper_demo(block_index)
            verify = ledger.verify_chain()
            return jsonify({"action": "repaired", "block_index": block_index, "verification": verify})
        ok = ledger.simulate_ledger_tamper(block_index)
        if not ok:
            return jsonify({"error": f"Block #{block_index} not found"}), 404
        verify = ledger.verify_chain()
        return jsonify({"action": "tampered", "block_index": block_index, "verification": verify})

    @app.route("/api/single-window/lookup/<consignment_id>", methods=["GET"])
    def single_window_mock(consignment_id: str):
        """Mock National Single-Window integration endpoint for legacy port/customs systems."""
        c = contracts._get_consignment_or_404(consignment_id)
        return jsonify(
            {
                "source": "TradeChain-SingleWindow-Adapter-v1",
                "consignment_id": c["consignment_id"],
                "container_id": c["container_id"],
                "stage": c["stage"],
                "risk_level": c["risk_level"],
                "payment_status": c["payment"]["status"],
                "customs_release_pass": c["release_pass"],
                "onchain_tx_anchor": c.get("last_tx_id"),
            }
        )

    return app


if __name__ == "__main__":
    application = create_app()
    port = int(os.environ.get("PORT", 5000))
    print(f"TradeChain running on http://127.0.0.1:{port}")
    application.run(host="127.0.0.1", port=port, debug=False)
