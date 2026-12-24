"""The archive a Foundry build runs, assembled from the sources in this image.

A deploy and a destroy package it the same way, so a destroy never runs an archive that has
been sitting in S3 since an earlier request.
"""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

from core.config import settings


def _add_dir(zf: zipfile.ZipFile, src_dir: str, arc_prefix: str) -> None:
    for root, dirs, filenames in os.walk(src_dir):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("terraform.tfstate.d", "node_modules", "__pycache__")]
        for fname in filenames:
            if fname.startswith(".") or fname.endswith(".tfstate") or fname.endswith(".tfstate.backup"):
                continue
            full = os.path.join(root, fname)
            zf.write(full, os.path.join(arc_prefix, os.path.relpath(full, src_dir)))


def sources(use_case_name: str, deployment_pattern: str) -> list:
    """Every source directory `build` reads, for binding an approval to their content."""
    iac = settings.FOUNDRY_IAC_PATH
    return [os.path.join(iac, deployment_pattern), os.path.join(iac, "shared"), settings.FOUNDRY_DOCKER_PATH,
            settings.FOUNDRY_SRC_PATH, os.path.join(settings.FOUNDRY_USE_CASES_PATH, use_case_name, "src"),
            str(Path(iac).parent.parent / "data" / "samples"), os.path.join(settings.FOUNDRY_UI_PATH, use_case_name),
            os.path.join(iac, deployment_pattern, "ui")]


def build(use_case_name: str, deployment_pattern: str) -> bytes:
    """The zip for one use case. Raises `FileNotFoundError` for a pattern without IaC."""
    iac_dir = os.path.join(settings.FOUNDRY_IAC_PATH, deployment_pattern)
    shared_dir = os.path.join(settings.FOUNDRY_IAC_PATH, "shared")
    if not os.path.isdir(iac_dir):
        raise FileNotFoundError(f"IaC directory not found: {iac_dir}")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # IaC (pattern-specific: infra/, runtime/, etc.)
        _add_dir(zf, iac_dir, "")
        # Shared Terraform module
        if os.path.isdir(shared_dir):
            _add_dir(zf, shared_dir, "shared")
        # Docker build context
        if os.path.isdir(settings.FOUNDRY_DOCKER_PATH):
            _add_dir(zf, settings.FOUNDRY_DOCKER_PATH, "docker")
        # Foundations source (for Docker image)
        if os.path.isdir(settings.FOUNDRY_SRC_PATH):
            _add_dir(zf, settings.FOUNDRY_SRC_PATH, "app_src")
        # Use case source (for Docker image)
        uc_src = os.path.join(settings.FOUNDRY_USE_CASES_PATH, use_case_name, "src")
        if os.path.isdir(uc_src):
            _add_dir(zf, uc_src, f"use_cases/{use_case_name}/src")
        # Sample data (for Terraform s3_object uploads)
        data_dir = Path(settings.FOUNDRY_IAC_PATH).parent.parent / "data" / "samples"
        if data_dir.is_dir():
            _add_dir(zf, str(data_dir), "data/samples")
        # UI source (per-use-case, only if ui/{use_case_name}/ exists), with its Terraform module
        ui_src = os.path.join(settings.FOUNDRY_UI_PATH, use_case_name)
        if os.path.isdir(ui_src):
            _add_dir(zf, ui_src, f"ui/{use_case_name}")
            ui_iac = os.path.join(settings.FOUNDRY_IAC_PATH, deployment_pattern, "ui")
            if os.path.isdir(ui_iac):
                _add_dir(zf, ui_iac, "ui_iac")
    return buf.getvalue()
