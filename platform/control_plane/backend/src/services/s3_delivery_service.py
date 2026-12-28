"""S3 delivery service — packages and uploads templates to S3"""

import boto3
import hashlib
import json
import os
import logging
from decimal import Decimal
from pathlib import Path
from typing import Dict, Any

from services.zip_service import ZipService
from core import aws_clients
from core import region_config
from secure.secrets import TEMPLATE_SECRET_INPUTS, find_raw_secret_parameters

logger = logging.getLogger(__name__)


def _tfvars_json(value: Any, depth: int = 0) -> str:
    """Encode JSON parameters without rounding Decimal values read from DynamoDB."""
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Terraform parameters require finite decimal values")
        return str(value)
    if isinstance(value, dict) and value:
        items = [json.dumps(key) + ": " + _tfvars_json(item, depth + 1) for key, item in value.items()]
        start, end = "{", "}"
    elif isinstance(value, (list, tuple)) and value:
        items = [_tfvars_json(item, depth + 1) for item in value]
        start, end = "[", "]"
    else:
        return json.dumps(value)
    indent = "  " * depth
    child_indent = "\n" + indent + "  "
    return start + child_indent + ("," + child_indent).join(items) + "\n" + indent + end


class DeliveredKey(str):
    """The S3 key of an uploaded bundle, carrying the SHA-256 of the bytes uploaded under it.

    The digest is taken from memory, so nothing that can write the bucket can change what the
    build is told to expect."""

    sha256 = ""


def upload_bundle(s3: Any, bucket: str, key: str, data: bytes) -> DeliveredKey:
    """Upload one build archive. The ONLY way a bundle reaches the pipeline."""
    s3.put_object(Bucket=bucket, Key=key, Body=data)
    delivered = DeliveredKey(key)
    delivered.sha256 = hashlib.sha256(data).hexdigest()
    return delivered


def record_bundle(deployment: Any, key: str) -> None:
    """Point `deployment` at the bundle just uploaded. A key without a digest builds nothing."""
    deployment.s3_key = str(key)
    deployment.s3_sha256 = getattr(key, "sha256", "")


class S3DeliveryService:
    def __init__(self, region: str | None = None):
        region = region or region_config.control_region()
        self.s3 = aws_clients.client("s3", region)
        self.zipper = ZipService()

    def _read_template_files(self, template_path: str, iac_path: str) -> Dict[str, bytes]:
        """Read template files into memory, filtering to selected IaC only."""
        files = {}
        src = Path(template_path)
        iac_dir = src / iac_path  # e.g., iac/terraform

        for root, dirs, filenames in os.walk(src):
            # Skip hidden dirs, __pycache__, node_modules
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("__pycache__", "node_modules")]

            rel_root = Path(root).relative_to(src)

            # If we're inside iac/, only include the selected subdirectory
            if str(rel_root).startswith("iac"):
                if not str(src / rel_root).startswith(str(iac_dir)):
                    continue

            for fname in filenames:
                if fname.startswith("."):
                    continue
                full = Path(root) / fname
                rel = str(rel_root / fname)
                files[rel] = full.read_bytes()

        return files

    def _generate_tfvars(self, files: Dict[str, bytes], parameters: Dict[str, Any], iac_path: str) -> Dict[str, bytes]:
        """Generate a terraform.auto.tfvars.json alongside the Terraform files.

        This ensures all deployment parameters are available as Terraform variables,
        so CodeBuild doesn't need to generate tfvars from environment variables.
        """
        # Find the IaC directory prefix in the file paths
        tf_dirs = set()
        for fpath in files:
            if fpath.endswith(".tf"):
                tf_dirs.add(str(Path(fpath).parent))

        tfvars_content = _tfvars_json(parameters).encode("utf-8")

        # Always place tfvars at root for custom deploy.sh scripts
        files["deploy.auto.tfvars.json"] = tfvars_content
        logger.info(f"Generated root deploy.auto.tfvars.json with {len(parameters)} parameters")

        if not tf_dirs:
            return files

        # Also place tfvars in each Terraform directory found
        for tf_dir in tf_dirs:
            # Only place at the root IaC level, not inside nested modules
            if "modules/" in tf_dir:
                continue
            tfvars_path = f"{tf_dir}/deploy.auto.tfvars.json" if tf_dir != "." else "deploy.auto.tfvars.json"
            files[tfvars_path] = tfvars_content
            logger.info(f"Generated {tfvars_path} with {len(parameters)} parameters")

        return files

    def deliver_template(
        self,
        template_path: str,
        template_id: str,
        deployment_id: str,
        iac_path: str,
        parameters: Dict[str, Any],
        s3_bucket: str,
    ) -> str:
        """Package template with selected IaC and upload to S3. Returns s3_key.

        PARAMETERS ARE DATA. Template source goes into the archive byte for byte; the values
        go only into `deploy.auto.tfvars.json`, which Terraform loads itself and every
        deploy.sh reads as JSON. This used to replace `${NAME}` with the caller's text in
        every file, scripts included, for any name the caller chose, so a value containing
        `$(...)` or a quote ran in the build with the deploy role.
        """
        # New deployments reach here with references only (DeploymentService swaps them
        # in). A raw value here is a legacy row being redeployed or destroyed; it is
        # packaged unchanged so that teardown still works, and named (never valued) so
        # the row shows up for the dry-run migration in secure/secrets.py.
        legacy_raw = [
            n for n in find_raw_secret_parameters(parameters)
            if n in TEMPLATE_SECRET_INPUTS.get(template_id, {})
        ]
        if legacy_raw:
            logger.warning(
                "Deployment %s packages legacy raw secret parameters %s; migrate to *_secret_arn",
                deployment_id, legacy_raw,
            )
        # Read files
        files = self._read_template_files(template_path, iac_path)

        # The only channel for parameter values: see the docstring.
        files = self._generate_tfvars(files, parameters, iac_path)

        # Zip
        zip_bytes = self.zipper.create_zip(files)

        # Upload
        s3_key = f"deployments/{deployment_id}/{template_id}.zip"
        delivered = upload_bundle(self.s3, s3_bucket, s3_key, zip_bytes)
        logger.info(f"Uploaded to s3://{s3_bucket}/{s3_key}")
        return delivered
