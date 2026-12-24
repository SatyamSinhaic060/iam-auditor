# 🛡️ AWS IAM Least-Privilege & Drift Auditor (v2.0)

An automated, multi-agent AWS security platform that discovers high-risk IAM roles with **Steampipe**, correlates granted permissions against **30-day CloudTrail activity**, drafts least-privilege (or Zero-Trust Deny-All lockout) policies with **Gemini**, validates them deterministically via **AWS IAM Access Analyzer**, pauses for **Human-in-the-Loop (HITL)** approval, and exports clean **Terraform HCL**.

---

## 🏗️ Architecture

```text
Steampipe SQL Discovery (batch_scan.py)
   │  Prioritizes non-service roles with risky attachments / inline policies / privileged names
   ▼
Collector Agent (Steampipe + Boto3)
   │  IAM role policies, public S3 buckets, deduplicated 30-day CloudTrail events
   ▼
Blast-Radius Analyst (Gemini Structured Output)
   │  Risk score (0–100), unused permissions, escalation paths
   ▼
Remediation Agent (Gemini Structured Output)
   │  Least-privilege JSON policy (or explicit Deny-All lockout for stale roles)
   ▼
Validator Guardrail (AWS IAM Access Analyzer) ──► Auto-fix loop (up to 3 attempts)
   │  Zero errors / security warnings required
   ▼
Human-in-the-Loop Gate (LangGraph + SqliteSaver)
   │  Approve (y) / Revise with feedback (n) / Skip & resume later (s)
   ▼
Deterministic Terraform Exporter (remediations/<RoleName>.tf)
```

---

## ✨ Key Features

- **SQL-Based Discovery (`Steampipe`):** Queries AWS IAM roles and S3 Public Access Blocks in parallel, automatically skipping `AWSServiceRole*` and ranking high-risk roles first.
- **Hybrid Data Collection (`Steampipe` + `Boto3`):** Uses Steampipe for posture inventory and `boto3` for paginated, deduplicated 30-day CloudTrail `LookupEvents`.
- **Zero-Trust Stale Role Lockout:** Roles with zero CloudTrail activity over the past 30 days are automatically classified as `STALE ROLE` and assigned an explicit `Deny-All` (`StaleRoleLockoutDenyAll`) lockout policy.
- **Deterministic Validation Loop:** Every drafted IAM policy is checked by **AWS IAM Access Analyzer** (`validate_policy`). Blocking errors/warnings trigger an automatic self-correction loop before reaching a human reviewer.
- **Persistent HITL Checkpointing:** Uses LangGraph `SqliteSaver` (`auditor_checkpoints.sqlite`) so audits can be paused, skipped, and resumed across sessions.
- **Clean Terraform HCL Export:** Formats validated IAM JSON deterministically into properly indented `.tf` files under `remediations/`—eliminating LLM syntax glitches.
- **Risk-Ranked Leaderboard:** Saves batch audit results and risk scores to `batch_audit_report.json`.

---

## 📂 Project Structure

```text
iam-auditor/
├── batch_scan.py      # Steampipe discovery & interactive multi-role CLI orchestrator
├── graph.py           # LangGraph multi-agent workflow, HITL gate, & Terraform exporter
├── tools.py           # Steampipe SQL helpers, CloudTrail collector, & Access Analyzer validator
├── state.py           # Pydantic schemas & LangGraph TypedDict state definition
├── requirements.txt   # Python dependencies
├── .gitignore         # Excludes secrets, SQLite state, reports, and generated .tf files
└── remediations/      # (Generated) Approved Terraform HCL policies per role
```

---

## 🚀 Setup & Installation

### Prerequisites
- Python 3.10+
- AWS CLI configured (`aws configure`) with read access to IAM, S3, CloudTrail, and Access Analyzer
- [Steampipe](https://steampipe.io/downloads) installed with the AWS plugin

### 1. Clone & Install Dependencies
```bash
git clone [https://github.com/SatyamSinhaic060/iam-auditor.git](https://github.com/SatyamSinhaic060/iam-auditor.git)
cd iam-auditor

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Install the Steampipe AWS Plugin
```bash
steampipe plugin install aws
steampipe query "select name, arn from aws_iam_role limit 5;"
```

### 3. Configure Environment Variables
Create a `.env` file in the project root:
```env
GEMINI_API=your_gemini_api_key_here
TARGET_ROLE_ARN=arn:aws:iam::123456789012:role/YourRoleName
```

---

## 💻 Usage

### Batch Scan (Recommended)
Discover all non-service IAM roles, sort them by risk priority, and interactively audit selected roles:
```bash
python3 batch_scan.py
```
- Enter specific role numbers (e.g., `1,4`), `high` for high-priority roles only, or `all`.
- At the HITL prompt:
  - `y` — Approve and export `remediations/<RoleName>.tf`
  - `n` — Reject and provide feedback for the Remediation Agent to revise
  - `s` — Skip for now (state is preserved in SQLite)

### Single-Role Audit
```bash
python3 graph.py arn:aws:iam::123456789012:role/YourRoleName
```

---

## 📸 Screenshots

> Put your three redacted images in an `assets/` folder (or upload them directly in the GitHub README editor) and update the filenames below.

<img width="1910" height="951" alt="Screenshot 2026-12-18 111916" src="https://github.com/user-attachments/assets/be7afac6-f6df-4d67-b484-6980c5bce20e" />
<img width="1917" height="967" alt="Screenshot 2026-12-18 111954" src="https://github.com/user-attachments/assets/0e629a4e-3d6d-4269-94df-b746c306ae18" />
<img width="1912" height="516" alt="Screenshot 2026-12-18 112046" src="https://github.com/user-attachments/assets/874a2cc8-b6fb-47c0-bf1c-089439e91067" />

<img width="1917" height="953" alt="Screenshot 2026-12-24 113920" src="https://github.com/user-attachments/assets/e8afd8ca-34df-4fda-820e-b3ebb0082761" />
<img width="1913" height="562" alt="Screenshot 2026-12-24 113959" src="https://github.com/user-attachments/assets/2410197d-b94b-41e7-a696-cc87863f9bb4" />
<img width="1916" height="780" alt="Screenshot 2026-12-24 114017" src="https://github.com/user-attachments/assets/2ae7afe6-c4f5-45ba-8051-aa1f0dd8a83d" />

---

## 🔒 Security Note

This tool reads live AWS metadata and saves local state during execution. The included `.gitignore` automatically excludes `.env`, `*.sqlite`, `batch_audit_report.json`, and `remediations/` to prevent accidental commits of credentials, account IDs, or generated infrastructure artifacts.
