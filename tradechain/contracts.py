"""Smart Contract Engine (Chaincode) for TradeChain.

Enforces RBAC, document hash registration & duplicate prevention, automated risk
flagging, deterministic duty calculation, sequential multi-party approvals,
payment-gated cargo release, role-based data privacy, and analytics/evaluation.
"""

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .ledger import PermissionedLedger
from .models import (
    ACTORS_DIRECTORY,
    APPROVAL_SEQUENCE,
    DEFAULT_TARIFF,
    HIGH_RISK_ORIGINS,
    HS_TARIFF_SCHEDULE,
    REPEAT_OFFENDER_IDS,
    REQUIRED_DOCUMENTS,
    STAGE_ORDER,
    ActorRole,
    ApprovalStep,
    CargoStage,
    DocumentType,
)
from .storage import OffChainStorage


class SmartContractError(Exception):
    """Raised when a smart contract rule or RBAC check fails."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class TradeChainContracts:
    """Smart contract execution layer backed by PermissionedLedger and OffChainStorage."""

    def __init__(self, ledger: PermissionedLedger, storage: OffChainStorage):
        self.ledger = ledger
        self.storage = storage

    # ------------------------------------------------------------------
    # Actor & RBAC helpers
    # ------------------------------------------------------------------
    def resolve_actor(self, actor_id: str) -> Dict[str, str]:
        actor = ACTORS_DIRECTORY.get(actor_id)
        if not actor:
            raise SmartContractError(
                f"Unknown or unauthenticated MSP identity '{actor_id}'", status_code=401
            )
        return actor

    def require_role(
        self,
        actor_id: str,
        allowed_roles: List[ActorRole],
        action: str,
        consignment_id: Optional[str] = None,
    ) -> Dict[str, str]:
        actor = self.resolve_actor(actor_id)
        role_values = {r.value for r in allowed_roles}
        if actor["role"] not in role_values:
            msg = (
                f"RBAC Violation: {actor['name']} ({actor['role']}) is not authorized "
                f"to perform {action}. Required: {', '.join(sorted(role_values))}"
            )
            self.ledger.log_audit_event(
                actor_id=actor["actor_id"],
                actor_role=actor["role"],
                action=action,
                status="ACCESS_DENIED",
                detail=msg,
                consignment_id=consignment_id,
            )
            raise SmartContractError(msg, status_code=403)
        return actor

    def _get_consignment_or_404(self, consignment_id: str) -> Dict[str, Any]:
        c = self.ledger.get_consignment_state(consignment_id)
        if not c:
            raise SmartContractError(
                f"Consignment '{consignment_id}' not found on ledger", status_code=404
            )
        return c

    # ------------------------------------------------------------------
    # Consignment Creation
    # ------------------------------------------------------------------
    def create_consignment(
        self,
        actor_id: str,
        description: str,
        hs_code: str,
        declared_value_usd: float,
        weight_kg: float,
        origin_country: str,
        container_id: str,
        importer_id: Optional[str] = None,
        consignment_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        actor = self.require_role(
            actor_id,
            [ActorRole.IMPORTER, ActorRole.CLEARING_AGENT],
            action="CREATE_CONSIGNMENT",
        )
        if declared_value_usd <= 0 or weight_kg <= 0:
            raise SmartContractError("Declared value and weight must be positive numbers")
        if not hs_code or len(hs_code.strip()) < 2:
            raise SmartContractError("Valid HS code (at least 2 digits) is required")

        cid = consignment_id or f"TC-{datetime.now(timezone.utc).strftime('%Y')}-{uuid.uuid4().hex[:6].upper()}"
        if self.ledger.get_consignment_state(cid):
            raise SmartContractError(f"Consignment '{cid}' already exists", status_code=409)

        resolved_importer = importer_id or (
            actor["actor_id"] if actor["role"] == ActorRole.IMPORTER.value else "IMP-001"
        )
        now = datetime.now(timezone.utc).isoformat()

        approvals = [
            {
                "step": item["step"],
                "role": item["role"],
                "label": item["label"],
                "status": "PENDING",
                "approved_by": None,
                "approved_at": None,
                "notes": None,
                "tx_id": None,
            }
            for item in APPROVAL_SEQUENCE
        ]

        consignment = {
            "consignment_id": cid,
            "container_id": container_id.strip().upper(),
            "description": description.strip(),
            "hs_code": hs_code.strip(),
            "declared_value_usd": round(float(declared_value_usd), 2),
            "weight_kg": round(float(weight_kg), 2),
            "origin_country": origin_country.strip().upper(),
            "importer_id": resolved_importer,
            "created_by": actor["actor_id"],
            "created_at": now,
            "updated_at": now,
            "stage": CargoStage.REGISTERED.value,
            "stage_history": [
                {
                    "stage": CargoStage.REGISTERED.value,
                    "timestamp": now,
                    "actor_id": actor["actor_id"],
                    "actor_role": actor["role"],
                }
            ],
            "documents": {},
            "risk_level": "LOW",
            "risk_score": 0,
            "risk_flags": [],
            "inspection_required": False,
            "inspection_outcome": None,
            "duty_assessment": None,
            "payment": {
                "status": "UNPAID",
                "amount_paid_usd": 0.0,
                "reference": None,
                "paid_at": None,
                "confirmed_by": None,
            },
            "approvals": approvals,
            "release_pass": None,
            "iot_telemetry": [],
        }

        # Run initial risk evaluation and duty preview
        self._evaluate_risk_internal(consignment)
        commit = self.ledger.commit_transaction(
            tx_type="CONSIGNMENT_CREATED",
            actor=actor,
            consignment_id=cid,
            payload={
                "container_id": consignment["container_id"],
                "hs_code": consignment["hs_code"],
                "declared_value_usd": consignment["declared_value_usd"],
                "origin_country": consignment["origin_country"],
                "risk_level": consignment["risk_level"],
            },
        )
        consignment["last_tx_id"] = commit["tx_id"]
        self.ledger.save_consignment_state(consignment)
        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action="CREATE_CONSIGNMENT",
            status="SUCCESS",
            detail=f"Registered consignment {cid} ({description}, HS {hs_code}, ${declared_value_usd:,.2f})",
            consignment_id=cid,
            tx_id=commit["tx_id"],
        )
        return consignment

    # ------------------------------------------------------------------
    # Digital Document Registry (Off-chain storage + On-chain hash)
    # ------------------------------------------------------------------
    def register_document(
        self,
        actor_id: str,
        consignment_id: str,
        doc_type: str,
        filename: str,
        content_bytes: bytes,
        declared_doc_value_usd: Optional[float] = None,
        declared_doc_weight_kg: Optional[float] = None,
    ) -> Dict[str, Any]:
        actor = self.require_role(
            actor_id,
            [
                ActorRole.IMPORTER,
                ActorRole.CLEARING_AGENT,
                ActorRole.SHIPPING_LINE,
                ActorRole.REGULATOR,
            ],
            action="REGISTER_DOCUMENT",
            consignment_id=consignment_id,
        )
        consignment = self._get_consignment_or_404(consignment_id)

        try:
            dtype = DocumentType(doc_type).value
        except ValueError:
            raise SmartContractError(
                f"Invalid document type '{doc_type}'. Allowed: {[d.value for d in DocumentType]}"
            )

        sha256_hash = self.storage.compute_sha256(content_bytes)

        # Prevent forged / duplicated documents across different consignments
        existing = self.ledger.find_doc_hash(sha256_hash)
        if existing and existing["consignment_id"] != consignment_id:
            flag_msg = (
                f"Duplicate document hash {sha256_hash[:16]}... previously registered "
                f"on {existing['consignment_id']} ({existing['doc_type']})"
            )
            if flag_msg not in consignment["risk_flags"]:
                consignment["risk_flags"].append(flag_msg)
            consignment["risk_level"] = "HIGH"
            consignment["risk_score"] = max(consignment["risk_score"], 85)
            consignment["inspection_required"] = True
            self.ledger.save_consignment_state(consignment)
            self.ledger.log_audit_event(
                actor_id=actor["actor_id"],
                actor_role=actor["role"],
                action="REGISTER_DOCUMENT",
                status="REJECTED_DUPLICATE",
                detail=flag_msg,
                consignment_id=consignment_id,
            )
            raise SmartContractError(
                f"Duplicate Document Blocked by Smart Contract: {flag_msg}",
                status_code=409,
            )

        stored = self.storage.store_document(
            content=content_bytes,
            filename=filename,
            doc_type=dtype,
            consignment_id=consignment_id,
            uploaded_by=actor["actor_id"],
        )

        if not existing:
            self.ledger.register_doc_hash(
                sha256=stored["sha256"],
                consignment_id=consignment_id,
                doc_type=dtype,
                blob_key=stored["blob_key"],
                cid=stored["cid"],
                actor_id=actor["actor_id"],
            )

        doc_entry = {
            "doc_type": dtype,
            "filename": filename,
            "sha256": stored["sha256"],
            "cid": stored["cid"],
            "blob_key": stored["blob_key"],
            "size_bytes": stored["size_bytes"],
            "uploaded_by": actor["actor_id"],
            "uploaded_at": stored["stored_at"],
            "verified": True,
            "declared_doc_value_usd": declared_doc_value_usd,
            "declared_doc_weight_kg": declared_doc_weight_kg,
        }
        consignment["documents"][dtype] = doc_entry

        # Re-evaluate risk (checks invoice/packing list mismatches!)
        self._evaluate_risk_internal(consignment)
        consignment["updated_at"] = datetime.now(timezone.utc).isoformat()

        # On-chain payload stores ONLY hash & CID (never raw file bytes)
        commit = self.ledger.commit_transaction(
            tx_type="DOCUMENT_HASH_REGISTERED",
            actor=actor,
            consignment_id=consignment_id,
            payload={
                "doc_type": dtype,
                "sha256": stored["sha256"],
                "cid": stored["cid"],
                "size_bytes": stored["size_bytes"],
                "risk_level": consignment["risk_level"],
            },
        )
        doc_entry["tx_id"] = commit["tx_id"]
        consignment["last_tx_id"] = commit["tx_id"]
        self.ledger.save_consignment_state(consignment)
        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action="REGISTER_DOCUMENT",
            status="SUCCESS",
            detail=f"Registered {dtype} ({filename}); on-chain SHA-256={stored['sha256'][:16]}...",
            consignment_id=consignment_id,
            tx_id=commit["tx_id"],
        )
        return consignment

    def verify_document(
        self,
        actor_id: str,
        consignment_id: str,
        doc_type: str,
        candidate_bytes: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        actor = self.resolve_actor(actor_id)
        consignment = self._get_consignment_or_404(consignment_id)
        doc = consignment["documents"].get(doc_type)
        if not doc:
            raise SmartContractError(
                f"Document '{doc_type}' not registered for {consignment_id}", status_code=404
            )

        expected_hash = doc["sha256"]
        if candidate_bytes is not None:
            actual_hash = self.storage.compute_sha256(candidate_bytes)
            valid = actual_hash == expected_hash
            detail = (
                "Uploaded file matches on-chain SHA-256 hash"
                if valid
                else f"FORGERY / TAMPERING DETECTED: candidate SHA-256 ({actual_hash[:16]}...) != on-chain ({expected_hash[:16]}...)"
            )
        else:
            valid, actual_hash, detail = self.storage.verify_offchain_integrity(
                doc["blob_key"], expected_hash
            )

        doc["verified"] = valid
        self.ledger.save_consignment_state(consignment)
        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action="VERIFY_DOCUMENT",
            status="VERIFIED" if valid else "TAMPER_DETECTED",
            detail=f"{doc_type}: {detail}",
            consignment_id=consignment_id,
        )
        return {
            "consignment_id": consignment_id,
            "doc_type": doc_type,
            "valid": valid,
            "onchain_sha256": expected_hash,
            "computed_sha256": actual_hash,
            "detail": detail,
        }

    # ------------------------------------------------------------------
    # Risk Engine
    # ------------------------------------------------------------------
    def _evaluate_risk_internal(self, consignment: Dict[str, Any]) -> None:
        flags: List[str] = [
            f for f in consignment.get("risk_flags", []) if "Duplicate document" in f
        ]
        score = 85 if flags else 0

        if consignment["importer_id"] in REPEAT_OFFENDER_IDS:
            flags.append(f"Repeat-offender importer profile ({consignment['importer_id']})")
            score += 45

        if consignment["origin_country"] in HIGH_RISK_ORIGINS:
            flags.append(f"High-risk origin port ({consignment['origin_country']})")
            score += 35

        hs_prefix = consignment["hs_code"][:2]
        tariff = HS_TARIFF_SCHEDULE.get(hs_prefix, DEFAULT_TARIFF)
        if tariff.get("regulated"):
            flags.append(f"Regulated HS category ({hs_prefix}: {tariff['category']})")
            score += 20

        if consignment["declared_value_usd"] >= 100000:
            flags.append(
                f"High-value consignment (${consignment['declared_value_usd']:,.2f} >= $100,000)"
            )
            score += 15

        # Cross-document declaration mismatch checks
        invoice = consignment["documents"].get(DocumentType.COMMERCIAL_INVOICE.value)
        if invoice and invoice.get("declared_doc_value_usd") is not None:
            inv_val = float(invoice["declared_doc_value_usd"])
            decl_val = float(consignment["declared_value_usd"])
            if abs(inv_val - decl_val) / max(decl_val, 1.0) > 0.05:
                flags.append(
                    f"Valuation mismatch: Declaration ${decl_val:,.2f} vs Invoice ${inv_val:,.2f}"
                )
                score += 50

        packing = consignment["documents"].get(DocumentType.PACKING_LIST.value)
        if packing and packing.get("declared_doc_weight_kg") is not None:
            pkg_wt = float(packing["declared_doc_weight_kg"])
            decl_wt = float(consignment["weight_kg"])
            if abs(pkg_wt - decl_wt) / max(decl_wt, 1.0) > 0.05:
                flags.append(
                    f"Weight mismatch: Declaration {decl_wt:,.1f}kg vs Packing List {pkg_wt:,.1f}kg"
                )
                score += 40

        score = min(score, 100)
        if score >= 50:
            level = "HIGH"
        elif score >= 20:
            level = "MEDIUM"
        else:
            level = "LOW"

        consignment["risk_score"] = score
        consignment["risk_level"] = level
        consignment["risk_flags"] = flags
        consignment["inspection_required"] = level in ("MEDIUM", "HIGH") or bool(
            tariff.get("regulated")
        )

    # ------------------------------------------------------------------
    # Duty Calculation & Bank Payment Settlement
    # ------------------------------------------------------------------
    def calculate_duty(self, actor_id: str, consignment_id: str) -> Dict[str, Any]:
        actor = self.require_role(
            actor_id, [ActorRole.CUSTOMS], action="CALCULATE_DUTY", consignment_id=consignment_id
        )
        consignment = self._get_consignment_or_404(consignment_id)

        hs_prefix = consignment["hs_code"][:2]
        tariff = HS_TARIFF_SCHEDULE.get(hs_prefix, DEFAULT_TARIFF)
        cif = float(consignment["declared_value_usd"])

        import_duty = round(cif * float(tariff["duty_rate"]), 2)
        excise_duty = round((cif + import_duty) * float(tariff["excise_rate"]), 2)
        vat_base = cif + import_duty + excise_duty
        vat_amount = round(vat_base * float(tariff["vat_rate"]), 2)
        inspection_fee = 150.0 if consignment["inspection_required"] else 50.0
        total_payable = round(import_duty + excise_duty + vat_amount + inspection_fee, 2)

        assessment = {
            "hs_code": consignment["hs_code"],
            "category": tariff["category"],
            "cif_value_usd": cif,
            "duty_rate": tariff["duty_rate"],
            "excise_rate": tariff["excise_rate"],
            "vat_rate": tariff["vat_rate"],
            "import_duty_usd": import_duty,
            "excise_duty_usd": excise_duty,
            "vat_usd": vat_amount,
            "inspection_fee_usd": inspection_fee,
            "total_payable_usd": total_payable,
            "assessed_by": actor["actor_id"],
            "assessed_at": datetime.now(timezone.utc).isoformat(),
        }
        consignment["duty_assessment"] = assessment
        consignment["updated_at"] = assessment["assessed_at"]

        commit = self.ledger.commit_transaction(
            tx_type="DUTY_ASSESSED",
            actor=actor,
            consignment_id=consignment_id,
            payload=assessment,
        )
        assessment["tx_id"] = commit["tx_id"]
        consignment["last_tx_id"] = commit["tx_id"]
        self.ledger.save_consignment_state(consignment)
        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action="CALCULATE_DUTY",
            status="SUCCESS",
            detail=f"Smart contract assessed duty: ${total_payable:,.2f} USD ({tariff['category']})",
            consignment_id=consignment_id,
            tx_id=commit["tx_id"],
        )
        return consignment

    def confirm_payment(
        self,
        actor_id: str,
        consignment_id: str,
        amount_usd: float,
        payment_reference: Optional[str] = None,
    ) -> Dict[str, Any]:
        actor = self.require_role(
            actor_id, [ActorRole.BANK], action="CONFIRM_PAYMENT", consignment_id=consignment_id
        )
        consignment = self._get_consignment_or_404(consignment_id)

        if not consignment.get("duty_assessment"):
            raise SmartContractError(
                "Cannot confirm payment before Customs duty assessment is completed"
            )

        # Ensure sequential workflow reached BANK_PAYMENT
        self._assert_prior_approvals_done(consignment, ApprovalStep.BANK_PAYMENT.value)

        expected = float(consignment["duty_assessment"]["total_payable_usd"])
        if round(float(amount_usd), 2) < round(expected, 2):
            raise SmartContractError(
                f"Insufficient payment: received ${amount_usd:,.2f}, expected ${expected:,.2f}"
            )

        now = datetime.now(timezone.utc).isoformat()
        ref = payment_reference or f"PAY-{uuid.uuid4().hex[:8].upper()}"
        consignment["payment"] = {
            "status": "PAID",
            "amount_paid_usd": round(float(amount_usd), 2),
            "reference": ref,
            "paid_at": now,
            "confirmed_by": actor["actor_id"],
        }

        # Mark BANK_PAYMENT step approved
        for step in consignment["approvals"]:
            if step["step"] == ApprovalStep.BANK_PAYMENT.value:
                step["status"] = "APPROVED"
                step["approved_by"] = actor["actor_id"]
                step["approved_at"] = now
                step["notes"] = f"Settled ${amount_usd:,.2f} (Ref: {ref})"

        consignment["updated_at"] = now
        commit = self.ledger.commit_transaction(
            tx_type="DUTY_PAYMENT_CONFIRMED",
            actor=actor,
            consignment_id=consignment_id,
            payload=consignment["payment"],
            endorse_orgs=["BankMSP", "CustomsMSP", "OrdererMSP"],
        )
        consignment["payment"]["tx_id"] = commit["tx_id"]
        for step in consignment["approvals"]:
            if step["step"] == ApprovalStep.BANK_PAYMENT.value:
                step["tx_id"] = commit["tx_id"]
        consignment["last_tx_id"] = commit["tx_id"]
        self.ledger.save_consignment_state(consignment)
        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action="CONFIRM_PAYMENT",
            status="SUCCESS",
            detail=f"Bank confirmed duty settlement of ${amount_usd:,.2f} (Ref {ref})",
            consignment_id=consignment_id,
            tx_id=commit["tx_id"],
        )
        return consignment

    # ------------------------------------------------------------------
    # Multi-Party Sequential Approval Workflow
    # ------------------------------------------------------------------
    def _assert_prior_approvals_done(
        self, consignment: Dict[str, Any], target_step: str
    ) -> Dict[str, Any]:
        for idx, item in enumerate(consignment["approvals"]):
            if item["step"] == target_step:
                if item["status"] == "APPROVED":
                    raise SmartContractError(f"Step '{target_step}' is already approved")
                for prev in consignment["approvals"][:idx]:
                    if prev["status"] != "APPROVED":
                        raise SmartContractError(
                            f"Sequential Workflow Violation: '{prev['label']}' ({prev['role']}) must sign off before '{item['label']}'"
                        )
                return item
        raise SmartContractError(f"Unknown approval step '{target_step}'")

    def approve_step(
        self,
        actor_id: str,
        consignment_id: str,
        step_name: str,
        notes: str = "",
        decision: str = "APPROVED",
    ) -> Dict[str, Any]:
        consignment = self._get_consignment_or_404(consignment_id)

        step_def = next(
            (s for s in APPROVAL_SEQUENCE if s["step"] == step_name), None
        )
        if not step_def:
            raise SmartContractError(f"Unknown approval step '{step_name}'")

        required_role = ActorRole(step_def["role"])
        actor = self.require_role(
            actor_id,
            [required_role],
            action=f"APPROVE_{step_name}",
            consignment_id=consignment_id,
        )

        target_entry = self._assert_prior_approvals_done(consignment, step_name)

        # Smart contract gating rules per step
        if step_name == ApprovalStep.CUSTOMS_ASSESSMENT.value:
            missing = [
                d.value for d in REQUIRED_DOCUMENTS if d.value not in consignment["documents"]
            ]
            if missing:
                raise SmartContractError(
                    f"Cannot complete Customs Assessment: missing mandatory documents {missing}"
                )
            if not consignment.get("duty_assessment"):
                self.calculate_duty(actor_id, consignment_id)
                consignment = self._get_consignment_or_404(consignment_id)
                target_entry = next(
                    s for s in consignment["approvals"] if s["step"] == step_name
                )

        if step_name == ApprovalStep.BANK_PAYMENT.value:
            raise SmartContractError(
                "Use Bank Payment Settlement endpoint/action to confirm exact duty amount"
            )

        if step_name == ApprovalStep.CUSTOMS_RELEASE.value:
            if consignment["payment"]["status"] != "PAID":
                raise SmartContractError(
                    "Release Blocked by Smart Contract: Duty payment must be confirmed by Bank first"
                )
            for doc_type, doc in consignment["documents"].items():
                if not doc.get("verified", True):
                    raise SmartContractError(
                        f"Release Blocked: Document '{doc_type}' failed hash verification"
                    )

        now = datetime.now(timezone.utc).isoformat()
        if decision == "REJECTED":
            target_entry["status"] = "REJECTED"
            target_entry["approved_by"] = actor["actor_id"]
            target_entry["approved_at"] = now
            target_entry["notes"] = notes or "Flagged during agency review"
            consignment["risk_level"] = "HIGH"
            consignment["risk_flags"].append(f"Rejected at {step_name}: {target_entry['notes']}")
            tx_type = "APPROVAL_REJECTED"
        else:
            target_entry["status"] = "APPROVED"
            target_entry["approved_by"] = actor["actor_id"]
            target_entry["approved_at"] = now
            target_entry["notes"] = notes or "Verified and signed off"
            tx_type = "STEP_APPROVED"

            # Synchronize cargo lifecycle stages automatically where appropriate
            stage_sync_map = {
                ApprovalStep.SHIPPING_MANIFEST.value: CargoStage.ARRIVAL.value,
                ApprovalStep.PORT_DISCHARGE.value: CargoStage.DISCHARGE.value,
                ApprovalStep.REGULATORY_INSPECTION.value: CargoStage.INSPECTION.value,
                ApprovalStep.CUSTOMS_RELEASE.value: CargoStage.RELEASE.value,
            }
            if step_name == ApprovalStep.REGULATORY_INSPECTION.value:
                consignment["inspection_outcome"] = "PASSED"
            if step_name in stage_sync_map:
                new_stage = stage_sync_map[step_name]
                if self._stage_index(new_stage) > self._stage_index(consignment["stage"]):
                    consignment["stage"] = new_stage
                    consignment["stage_history"].append(
                        {
                            "stage": new_stage,
                            "timestamp": now,
                            "actor_id": actor["actor_id"],
                            "actor_role": actor["role"],
                        }
                    )
            if step_name == ApprovalStep.CUSTOMS_RELEASE.value:
                consignment["release_pass"] = {
                    "pass_id": f"GATE-{uuid.uuid4().hex[:8].upper()}",
                    "issued_at": now,
                    "issued_by": actor["actor_id"],
                    "verification_token": self.ledger._sha256_str(
                        f"{consignment_id}:{now}:{actor['actor_id']}"
                    )[:16].upper(),
                }

        consignment["updated_at"] = now
        commit = self.ledger.commit_transaction(
            tx_type=tx_type,
            actor=actor,
            consignment_id=consignment_id,
            payload={
                "step": step_name,
                "decision": decision,
                "notes": target_entry["notes"],
                "cargo_stage": consignment["stage"],
            },
        )
        target_entry["tx_id"] = commit["tx_id"]
        consignment["last_tx_id"] = commit["tx_id"]
        self.ledger.save_consignment_state(consignment)
        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action=f"APPROVE_{step_name}",
            status=decision,
            detail=f"{step_def['label']} {decision.lower()} by {actor['name']}",
            consignment_id=consignment_id,
            tx_id=commit["tx_id"],
        )
        return consignment

    # ------------------------------------------------------------------
    # Cargo Lifecycle Tracking
    # ------------------------------------------------------------------
    @staticmethod
    def _stage_index(stage: str) -> int:
        return STAGE_ORDER.index(CargoStage(stage))

    def advance_stage(
        self, actor_id: str, consignment_id: str, target_stage: str, note: str = ""
    ) -> Dict[str, Any]:
        consignment = self._get_consignment_or_404(consignment_id)
        try:
            stage_enum = CargoStage(target_stage)
        except ValueError:
            raise SmartContractError(
                f"Invalid cargo stage '{target_stage}'. Allowed: {[s.value for s in STAGE_ORDER]}"
            )

        role_requirements = {
            CargoStage.ARRIVAL: [ActorRole.SHIPPING_LINE, ActorRole.PORT_AUTHORITY],
            CargoStage.DISCHARGE: [ActorRole.PORT_AUTHORITY],
            CargoStage.INSPECTION: [ActorRole.REGULATOR, ActorRole.CUSTOMS],
            CargoStage.RELEASE: [ActorRole.CUSTOMS],
            CargoStage.EXIT: [ActorRole.PORT_AUTHORITY],
        }
        if stage_enum == CargoStage.REGISTERED:
            raise SmartContractError("Cannot transition backwards to REGISTERED")

        actor = self.require_role(
            actor_id,
            role_requirements[stage_enum],
            action=f"CARGO_STAGE_{stage_enum.value}",
            consignment_id=consignment_id,
        )

        cur_idx = self._stage_index(consignment["stage"])
        tgt_idx = self._stage_index(stage_enum.value)
        if tgt_idx <= cur_idx:
            raise SmartContractError(
                f"Cargo is already at stage '{consignment['stage']}' (cannot move to '{stage_enum.value}')"
            )
        if tgt_idx > cur_idx + 1:
            expected_next = STAGE_ORDER[cur_idx + 1].value
            raise SmartContractError(
                f"Lifecycle Order Violation: cargo must pass '{expected_next}' before '{stage_enum.value}'"
            )

        if stage_enum == CargoStage.RELEASE:
            if consignment["payment"]["status"] != "PAID":
                raise SmartContractError(
                    "Cannot move cargo to RELEASE: duty payment is still UNPAID"
                )
            pending = [
                a["step"]
                for a in consignment["approvals"]
                if a["step"] != ApprovalStep.CUSTOMS_RELEASE.value and a["status"] != "APPROVED"
            ]
            if pending:
                raise SmartContractError(
                    f"Cannot move cargo to RELEASE: pending approvals {pending}"
                )

        if stage_enum == CargoStage.EXIT and consignment["stage"] != CargoStage.RELEASE.value:
            raise SmartContractError("Cargo must be in RELEASE stage before EXIT")

        now = datetime.now(timezone.utc).isoformat()
        consignment["stage"] = stage_enum.value
        consignment["stage_history"].append(
            {
                "stage": stage_enum.value,
                "timestamp": now,
                "actor_id": actor["actor_id"],
                "actor_role": actor["role"],
                "note": note,
            }
        )
        consignment["updated_at"] = now

        commit = self.ledger.commit_transaction(
            tx_type="CARGO_STAGE_UPDATED",
            actor=actor,
            consignment_id=consignment_id,
            payload={"stage": stage_enum.value, "note": note},
        )
        consignment["last_tx_id"] = commit["tx_id"]
        self.ledger.save_consignment_state(consignment)
        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action=f"CARGO_STAGE_{stage_enum.value}",
            status="SUCCESS",
            detail=f"Cargo {consignment_id} moved to {stage_enum.value}" + (f" ({note})" if note else ""),
            consignment_id=consignment_id,
            tx_id=commit["tx_id"],
        )
        return consignment

    # ------------------------------------------------------------------
    # IoT Cargo Tracking & Seal Telemetry
    # ------------------------------------------------------------------
    def record_iot_telemetry(
        self,
        actor_id: str,
        consignment_id: str,
        location: str,
        temperature_c: float,
        seal_status: str = "INTACT",
    ) -> Dict[str, Any]:
        """Record container IoT telemetry on-chain and trigger smart-contract alerts on breaches."""
        actor = self.require_role(
            actor_id,
            [ActorRole.SHIPPING_LINE, ActorRole.PORT_AUTHORITY, ActorRole.REGULATOR],
            action="RECORD_IOT_TELEMETRY",
            consignment_id=consignment_id,
        )
        consignment = self._get_consignment_or_404(consignment_id)
        normalized_seal = seal_status.strip().upper()
        if normalized_seal not in ("INTACT", "BROKEN"):
            raise SmartContractError("seal_status must be INTACT or BROKEN")

        now = datetime.now(timezone.utc).isoformat()
        telemetry_entry = {
            "reading_id": f"IOT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": now,
            "location": location.strip(),
            "temperature_c": round(float(temperature_c), 1),
            "seal_status": normalized_seal,
            "reported_by": actor["actor_id"],
            "alert_triggered": False,
        }

        alerts: List[str] = []
        if normalized_seal == "BROKEN":
            alerts.append(f"IoT Alert: Container e-seal BROKEN at {location.strip()}")
        if consignment["hs_code"].startswith("30") and not (2.0 <= float(temperature_c) <= 8.0):
            alerts.append(
                f"IoT Alert: Cold-chain breach ({temperature_c:.1f}C outside 2C-8C pharma band)"
            )

        if alerts:
            telemetry_entry["alert_triggered"] = True
            for msg in alerts:
                if msg not in consignment["risk_flags"]:
                    consignment["risk_flags"].append(msg)
            consignment["risk_level"] = "HIGH"
            consignment["risk_score"] = max(int(consignment.get("risk_score", 0)), 90)
            consignment["inspection_required"] = True

        consignment.setdefault("iot_telemetry", []).append(telemetry_entry)
        consignment["updated_at"] = now

        commit = self.ledger.commit_transaction(
            tx_type="IOT_TELEMETRY_RECORDED",
            actor=actor,
            consignment_id=consignment_id,
            payload=telemetry_entry,
        )
        telemetry_entry["tx_id"] = commit["tx_id"]
        consignment["last_tx_id"] = commit["tx_id"]
        self.ledger.save_consignment_state(consignment)
        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action="RECORD_IOT_TELEMETRY",
            status="ALERT" if alerts else "SUCCESS",
            detail=(
                f"IoT @ {location}: {temperature_c:.1f}C, seal={normalized_seal}"
                + (f" [{'; '.join(alerts)}]" if alerts else "")
            ),
            consignment_id=consignment_id,
            tx_id=commit["tx_id"],
        )
        return consignment

    # ------------------------------------------------------------------
    # Role-Scoped Data Privacy View
    # ------------------------------------------------------------------
    def apply_privacy_view(
        self, consignment: Dict[str, Any], actor_id: str
    ) -> Dict[str, Any]:
        """Mask sensitive commercial valuation/bank refs for logistics-only roles."""
        actor = self.resolve_actor(actor_id)
        role = actor["role"]
        copy = json.loads(json.dumps(consignment))
        financial_roles = {
            ActorRole.IMPORTER.value,
            ActorRole.CLEARING_AGENT.value,
            ActorRole.CUSTOMS.value,
            ActorRole.BANK.value,
        }
        if role not in financial_roles:
            copy["declared_value_usd_masked"] = True
            copy["declared_value_display"] = "RESTRICTED (Commercial Privacy)"
            if copy.get("duty_assessment"):
                copy["duty_assessment"]["cif_value_usd"] = None
                copy["duty_assessment"]["total_payable_usd"] = None
        else:
            copy["declared_value_usd_masked"] = False
            copy["declared_value_display"] = f"${copy['declared_value_usd']:,.2f}"
        return copy

    # ------------------------------------------------------------------
    # Analytics, Bottleneck & Evaluation Module
    # ------------------------------------------------------------------
    def compute_dashboard_metrics(self) -> Dict[str, Any]:
        consignments = self.ledger.list_consignments()
        chain_check = self.ledger.verify_chain()
        blocks = self.ledger.get_blocks(limit=500)

        total = len(consignments)
        cleared = [c for c in consignments if c["stage"] in (CargoStage.RELEASE.value, CargoStage.EXIT.value)]
        exited = [c for c in consignments if c["stage"] == CargoStage.EXIT.value]
        flagged_high = [c for c in consignments if c["risk_level"] == "HIGH"]
        paid_total = sum(
            float(c["payment"]["amount_paid_usd"])
            for c in consignments
            if c["payment"]["status"] == "PAID"
        )

        # Stage distribution & bottleneck queue per agency
        stage_counts = {s.value: 0 for s in STAGE_ORDER}
        agency_queue = {s["role"]: 0 for s in APPROVAL_SEQUENCE}
        clearance_durations_hrs: List[float] = []

        for c in consignments:
            stage_counts[c["stage"]] = stage_counts.get(c["stage"], 0) + 1
            for ap in c["approvals"]:
                if ap["status"] == "PENDING":
                    agency_queue[ap["role"]] = agency_queue.get(ap["role"], 0) + 1
                    break  # count only the current blocking agency bottleneck

            if c["stage"] in (CargoStage.RELEASE.value, CargoStage.EXIT.value) and len(c["stage_history"]) >= 2:
                try:
                    t0 = datetime.fromisoformat(c["stage_history"][0]["timestamp"])
                    rel = next(
                        (h for h in c["stage_history"] if h["stage"] == CargoStage.RELEASE.value),
                        c["stage_history"][-1],
                    )
                    t1 = datetime.fromisoformat(rel["timestamp"])
                    hrs = max((t1 - t0).total_seconds() / 3600.0, 0.01)
                    clearance_durations_hrs.append(round(hrs, 2))
                except Exception:
                    pass

        avg_clearance_hrs = (
            round(sum(clearance_durations_hrs) / len(clearance_durations_hrs), 2)
            if clearance_durations_hrs
            else 0.0
        )

        return {
            "kpis": {
                "total_consignments": total,
                "cleared_consignments": len(cleared),
                "exited_consignments": len(exited),
                "high_risk_flagged": len(flagged_high),
                "total_duty_collected_usd": round(paid_total, 2),
                "avg_clearance_hours": avg_clearance_hrs,
                "paper_baseline_hours": 108.0,  # ~4.5 days traditional paper customs benchmark
                "total_blocks": chain_check["blocks_verified"],
                "total_transactions": chain_check["transactions_verified"],
                "ledger_valid": chain_check["valid"],
            },
            "stage_distribution": stage_counts,
            "agency_bottlenecks": agency_queue,
            "chain_verification": chain_check,
            "recent_blocks_count": len(blocks),
        }

    def run_throughput_benchmark(self, tx_count: int = 50) -> Dict[str, Any]:
        """Measure transaction commit throughput (TPS) and chain verification latency."""
        tx_count = max(10, min(int(tx_count), 500))
        actor = ACTORS_DIRECTORY["CST-001"]
        batch_size = 10
        started = time.perf_counter()

        committed_blocks = 0
        for start in range(0, tx_count, batch_size):
            chunk_len = min(batch_size, tx_count - start)
            txs = [
                {
                    "tx_id": f"BENCH-{uuid.uuid4().hex[:8].upper()}",
                    "tx_type": "BENCHMARK_TELEMETRY",
                    "actor_id": actor["actor_id"],
                    "actor_role": actor["role"],
                    "org": actor["org"],
                    "consignment_id": f"BENCH-C-{start + i}",
                    "payload": {"seq": start + i, "status": "OK"},
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                for i in range(chunk_len)
            ]
            self.ledger.commit_batch_transactions(txs)
            committed_blocks += 1

        commit_elapsed = time.perf_counter() - started
        tps = round(tx_count / max(commit_elapsed, 1e-6), 2)
        verify_result = self.ledger.verify_chain()

        self.ledger.log_audit_event(
            actor_id=actor["actor_id"],
            actor_role=actor["role"],
            action="THROUGHPUT_BENCHMARK",
            status="SUCCESS",
            detail=f"Committed {tx_count} txs across {committed_blocks} blocks at {tps} TPS",
        )
        return {
            "transactions_committed": tx_count,
            "blocks_created": committed_blocks,
            "commit_duration_ms": round(commit_elapsed * 1000, 2),
            "throughput_tps": tps,
            "chain_integrity_after": verify_result["valid"],
            "full_chain_verify_ms": verify_result["verification_time_ms"],
        }
