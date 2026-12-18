# state.py
import operator
from typing import Annotated, List, Optional, TypedDict
from pydantic import BaseModel, Field


class Finding(BaseModel):
    severity: str = Field(description="CRITICAL, HIGH, MEDIUM, or LOW")
    title: str = Field(description="Short title of the escalation path or over-privilege")
    evidence: str = Field(description="Specific IAM actions granted vs CloudTrail actions actually used")
    recommendation: str = Field(description="What permissions should be removed or scoped down")


class AnalysisReport(BaseModel):
    risk_score: int = Field(description="Overall risk score from 0 (safe) to 100 (critical)")
    findings: List[Finding]
    unused_actions: List[str] = Field(description="Actions granted in IAM but never seen in CloudTrail")


class RemediationDraft(BaseModel):
    classification: str = Field(description="ACTIVE ROLE or STALE ROLE")
    summary: str = Field(description="Brief security summary explaining what was changed and why")
    iam_policy_json: str = Field(description="Valid raw AWS IAM JSON policy string only, no markdown backticks")


class AuditorState(TypedDict):
    target_role: str

    # Populated by Agent 1 (Config Collector)
    iam_policy: dict
    s3_acls: list
    cloudtrail_events: list

    # Populated by Agent 2 (Blast-Radius Analyst)
    analysis_report: Optional[dict]

    # Populated by Agent 3 (Policy Remediation)
    remediation_summary: Optional[str]
    remediated_policy_json: Optional[str]
    terraform_hcl: Optional[str]

    # Populated by Deterministic Validator (AWS IAM Access Analyzer)
    validation_findings: List[dict]
    validation_attempts: int

    # Populated by Human-in-the-Loop (appends feedback instead of overwriting)
    human_approved: Optional[bool]
    human_feedback: Annotated[List[str], operator.add]

    # Final status
    status: str
