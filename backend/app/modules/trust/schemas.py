"""Contracts for the trust center (audit anchors, integrity and build info)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field

from app.core.schemas import ORMModel, StrictModel

AnchorType = Literal["file", "worm", "http", "ledger", "manual"]


class AnchorCreate(StrictModel):
    checkpoint_id: UUID
    anchor_type: AnchorType
    external_id: str = Field(min_length=1, max_length=300)
    payload_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    note: str | None = Field(default=None, max_length=2000)


class AnchorVerify(StrictModel):
    payload_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class AnchorOut(ORMModel):
    id: UUID
    checkpoint_id: UUID
    anchor_type: str
    external_id: str
    payload_sha256: str
    status: str
    note: str | None
    anchored_by: str | None
    anchored_at: datetime
    verified_at: datetime | None
    verified_by: str | None


class CheckpointExportOut(StrictModel):
    format: str
    checkpoint_id: UUID
    org_id: UUID | None
    head_hash: str
    record_count: int
    key_id: str
    signature: str
    created_at: datetime
    payload_sha256: str


class AuditTrustOut(StrictModel):
    chain_valid: bool
    checked: int
    first_divergence: Any | None = None
    checkpoints: int
    anchors: int
    verified_anchors: int
    hmac_configured: bool
    key_id: str


class SecurityTrustOut(StrictModel):
    debug: bool
    rate_limit_enabled: bool
    audit_require_hmac: bool
    cookie_secure: bool
    openapi_exposed: bool
    allowed_origins: int
    environment: str


class BuildTrustOut(StrictModel):
    version: str
    python_version: str
    migration_current: str | None
    migration_head: str | None
    migration_current_matches_head: bool
    sbom_artifacts: list[str]
    mounted_domains: int


class TrustSummaryOut(StrictModel):
    organization_id: UUID
    generated_at: datetime
    audit: AuditTrustOut
    security: SecurityTrustOut
    build: BuildTrustOut
    dependencies: dict[str, str]
    disclaimer: str
