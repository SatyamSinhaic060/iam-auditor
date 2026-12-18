# tools.py
import json
import subprocess
from collections import Counter
from datetime import datetime, timedelta, timezone
import boto3
from botocore.exceptions import ClientError


def _extract_role_name(role_arn: str) -> str:
    return role_arn.split("/")[-1]


# --- Steampipe SQL Helpers ---
def run_steampipe_query(sql: str) -> list:
    """Runs a SQL query against Steampipe and returns a list of row dicts."""
    cmd = ["steampipe", "query", "--output", "json", sql]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        if not result.stdout.strip():
            return []
        parsed = json.loads(result.stdout)
        # Steampipe JSON output may wrap rows under "rows" depending on version
        if isinstance(parsed, dict) and "rows" in parsed:
            return parsed["rows"]
        return parsed if isinstance(parsed, list) else [parsed]
    except subprocess.CalledProcessError as e:
        return [{"error": e.stderr.strip()}]
    except json.JSONDecodeError as e:
        return [{"error": f"Failed to parse Steampipe JSON: {e}"}]


def discover_high_risk_roles_steampipe() -> list:
    """
    Uses Steampipe SQL to discover all customer/custom IAM roles (skipping AWSServiceRole*)
    and flags high-risk attached policies (e.g., AdministratorAccess, PowerUserAccess, FullAccess).
    """
    sql = """
    SELECT
      name,
      arn,
      attached_policy_arns,
      inline_policies_std
    FROM
      aws_iam_role
    WHERE
      arn NOT LIKE '%:role/aws-service-role/%'
      AND name NOT LIKE 'AWSServiceRoleFor%'
    ORDER BY
      name ASC;
    """
    rows = run_steampipe_query(sql)
    scored_roles = []

    for r in rows:
        if "error" in r:
            continue
        attached = r.get("attached_policy_arns") or []
        inline = r.get("inline_policies_std") or []

        risk_flags = []

        # 1. Check privileged role names (catches Admin, Terraform, etc.)
        name_lower = (r.get("name") or "").lower()
        if any(k in name_lower for k in ("admin", "poweruser", "terraform", "deploy")):
            risk_flags.append("Privileged role name")

        # 2. Check high-risk attached policies
        for p in attached:
            if any(k in p for k in ("AdministratorAccess", "PowerUserAccess", "FullAccess", "IAMFullAccess")):
                risk_flags.append(f"High-risk attached policy: {p.split('/')[-1]}")

        # 3. Check inline policies
        if inline:
            risk_flags.append(f"{len(inline)} inline policy(s) attached")

        scored_roles.append({
            "name": r.get("name"),
            "arn": r.get("arn"),
            "priority": "HIGH" if risk_flags else "NORMAL",
            "risk_flags": risk_flags,
        })

    # Sort HIGH priority roles first
    scored_roles.sort(key=lambda x: (0 if x["priority"] == "HIGH" else 1, x["name"] or ""))
    return scored_roles 


def fetch_iam_role_steampipe(role_arn: str) -> dict:
    """Fetches a role's inline and attached policies via Steampipe SQL."""
    sql = f"""
    SELECT
      name,
      arn,
      inline_policies_std,
      attached_policy_arns
    FROM
      aws_iam_role
    WHERE
      arn = '{role_arn}';
    """
    rows = run_steampipe_query(sql)
    return rows[0] if rows else {"error": "Role not found"}


def fetch_public_s3_buckets_steampipe() -> list:
    """Finds S3 buckets missing any Public Access Block setting via Steampipe SQL."""
    sql = """
    SELECT
      name,
      region,
      block_public_acls,
      block_public_policy,
      ignore_public_acls,
      restrict_public_buckets
    FROM
      aws_s3_bucket
    WHERE
      NOT block_public_acls
      OR NOT block_public_policy
      OR NOT ignore_public_acls
      OR NOT restrict_public_buckets;
    """
    return run_steampipe_query(sql)


# --- Boto3 Helpers (CloudTrail + IAM Access Analyzer) ---
def fetch_cloudtrail_events(role_arn: str, days: int = 30, max_events: int = 500) -> list:
    """Queries CloudTrail LookupEvents and deduplicates them with counts."""
    ct = boto3.client("cloudtrail")
    role_name = _extract_role_name(role_arn)
    start_time = datetime.now(timezone.utc) - timedelta(days=days)
    end_time = datetime.now(timezone.utc)

    event_counter = Counter()
    paginator = ct.get_paginator("lookup_events")

    try:
        pages = paginator.paginate(
            StartTime=start_time,
            EndTime=end_time,
            LookupAttributes=[{"AttributeKey": "Username", "AttributeValue": role_name}],
            PaginationConfig={"MaxItems": max_events},
        )
        for page in pages:
            for event in page.get("Events", []):
                resources = tuple(sorted(
                    r.get("ResourceName") for r in event.get("Resources", []) if r.get("ResourceName")
                ))
                key = (event.get("EventSource"), event.get("EventName"), resources)
                event_counter[key] += 1

        return [
            {
                "eventSource": source,
                "eventName": name,
                "resources": list(resources),
                "count": count,
            }
            for (source, name, resources), count in event_counter.most_common()
        ]
    except ClientError as e:
        return [{"error": str(e)}]


def validate_iam_policy_with_aws(policy_json: str) -> list:
    """
    Validates an IAM JSON policy using AWS IAM Access Analyzer.
    Returns a list of ERROR / SECURITY_WARNING findings (empty list = valid).
    """
    try:
        json.loads(policy_json)
    except json.JSONDecodeError as e:
        return [{"findingType": "ERROR", "issueCode": "INVALID_JSON", "findingDetails": str(e)}]

    aa = boto3.client("accessanalyzer")
    try:
        resp = aa.validate_policy(
            policyDocument=policy_json,
            policyType="IDENTITY_POLICY",
        )
        return [
            {
                "findingType": f["findingType"],
                "issueCode": f["issueCode"],
                "findingDetails": f["findingDetails"],
            }
            for f in resp.get("findings", [])
            if f["findingType"] in ("ERROR", "SECURITY_WARNING")
        ]
    except ClientError as e:
        return [{"findingType": "WARNING", "issueCode": "ACCESS_ANALYZER_API", "findingDetails": str(e)}]
