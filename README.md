# TradeChain: Blockchain-Based Customs Clearance & Cargo Tracking System

TradeChain is a permissioned consortium blockchain application for customs clearance and cargo tracking, implementing the architecture and functional requirements from *TradeChain: A Blockchain-Based Customs Clearance and Cargo Tracking System*.

## Features Implemented

- **Permissioned Blockchain Ledger (`tradechain/ledger.py`)**:
  - Consortium channel `tradechannel` with MSP identities (`ImporterMSP`, `ClearingAgentMSP`, `ShippingLineMSP`, `PortAuthorityMSP`, `CustomsMSP`, `BankMSP`, `RegulatorMSP`, `OrdererMSP`).
  - Cryptographically linked blocks persisted in SQLite with SHA-256 block hashes, Merkle transaction roots, and HMAC-SHA256 MSP endorsements.
- **Digital Document Registry (`tradechain/storage.py` & `tradechain/contracts.py`)**:
  - Stores raw files (`BILL_OF_LADING`, `COMMERCIAL_INVOICE`, `PACKING_LIST`, `CERTIFICATE_OF_ORIGIN`) in off-chain content-addressed storage (`offchain_storage/`) and anchors only the SHA-256 hash and IPFS-style CID on-chain.
  - Blocks duplicate document hashes across consignments (`409 Conflict`) and detects off-chain tampering via hash verification.
- **Smart Contract Workflow (`tradechain/contracts.py`)**:
  - **Multi-Party Sequential Approval**: Shipping Line -> Port Authority -> Regulator -> Customs Assessment -> Bank Payment -> Customs Release.
  - **Automated Duty Calculation & Payment Gating**: Computes import duty, excise, VAT, and inspection fees from HS tariff schedules (`tradechain/models.py`) and blocks cargo release until the Bank confirms exact settlement.
  - **Automated Risk Flagging**: Flags repeat offenders, high-risk origins, regulated HS codes, high-value shipments, and valuation/weight mismatches between declarations and uploaded documents.
  - **Cargo Lifecycle Tracking**: `REGISTERED -> ARRIVAL -> DISCHARGE -> INSPECTION -> RELEASE -> EXIT`, plus an SVG QR Gate Pass and a mock Single-Window lookup endpoint (`/api/single-window/lookup/<consignment_id>`).
  - **RBAC & Role-Scoped Privacy**: Unauthorized actions are rejected (`403 Forbidden`) and logged in the audit trail; commercial valuations are masked for non-financial logistics roles.
- **Dashboard & Evaluation Lab (`templates/index.html`)**:
  - Real-time KPIs, cargo lifecycle distribution, agency bottleneck queues, ledger explorer, audit trail, throughput benchmark (TPS), and live tamper-detection lab.

## Running the Application

```powershell
python app.py
```

Then open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

## Running Tests

```powershell
python -m pytest -v
```
