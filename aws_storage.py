import os
import json
import boto3
from dotenv import load_dotenv

load_dotenv()

S3_BUCKET = os.getenv("S3_BUCKET_NAME")
AWS_REGION = os.getenv("AWS_REGION", "ap-southeast-2")

s3_client = boto3.client(
    "s3",
    aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
    aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
    region_name=AWS_REGION,
) if os.getenv("AWS_ACCESS_KEY_ID") and S3_BUCKET else None

def archive_audit_to_s3(repo_name: str, patch_diff: str, findings: list):
    """Archives the generated .patch and findings JSON to AWS S3."""
    if not s3_client:
        return None
    safe_name = repo_name.replace("/", "_")
    try:
        if patch_diff:
            s3_client.put_object(
                Bucket=S3_BUCKET,
                Key=f"veridox-audits/{safe_name}/remediation.patch",
                Body=patch_diff.encode("utf-8"),
                ContentType="text/plain"
            )
        s3_client.put_object(
            Bucket=S3_BUCKET,
            Key=f"veridox-audits/{safe_name}/audit_findings.json",
            Body=json.dumps(findings, indent=2).encode("utf-8"),
            ContentType="application/json"
        )
        return f"https://{S3_BUCKET}.s3.{AWS_REGION}about:sanitized{safe_name}/audit_findings.json"
    except Exception as e:
        print(f"[S3 Archive Warning] {e}")
        return None
