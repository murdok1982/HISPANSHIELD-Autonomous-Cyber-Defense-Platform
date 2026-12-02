"""forensic governance (legal holds and signed evidence manifests)

Revision ID: 0021_forensic_governance
Revises: 0020_detection_lab
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0021_forensic_governance"
down_revision = "0020_detection_lab"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "legal_holds",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("scope", sa.String(length=20), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="active"),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("authority", sa.String(length=200), nullable=True),
        sa.Column("reference", sa.String(length=200), nullable=True),
        sa.Column("retain_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("placed_by", sa.String(length=120), nullable=True),
        sa.Column("placed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("released_by", sa.String(length=120), nullable=True),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("release_reason", sa.Text(), nullable=True),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence.id"], ondelete="CASCADE"),
        sa.CheckConstraint("scope IN ('case','evidence')", name="ck_legal_hold_scope"),
        sa.CheckConstraint("status IN ('active','released')", name="ck_legal_hold_status"),
        sa.CheckConstraint(
            "(scope = 'case' AND incident_id IS NOT NULL AND evidence_id IS NULL) OR "
            "(scope = 'evidence' AND evidence_id IS NOT NULL AND incident_id IS NULL)",
            name="ck_legal_hold_target",
        ),
    )
    op.create_index("ix_legal_holds_org_id", "legal_holds", ["org_id"])
    op.create_index("ix_legal_holds_incident_id", "legal_holds", ["incident_id"])
    op.create_index("ix_legal_holds_evidence_id", "legal_holds", ["evidence_id"])
    op.create_index("ix_legal_holds_org_status", "legal_holds", ["org_id", "status"])
    op.create_index(
        "uq_legal_hold_active_case",
        "legal_holds",
        ["incident_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active' AND incident_id IS NOT NULL"),
    )
    op.create_index(
        "uq_legal_hold_active_evidence",
        "legal_holds",
        ["evidence_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active' AND evidence_id IS NOT NULL"),
    )

    op.create_table(
        "evidence_manifests",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("manifest", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("signature", sa.String(length=64), nullable=True),
        sa.Column("key_id", sa.String(length=40), nullable=True),
        sa.Column("evidence_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("missing_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_by", sa.String(length=120), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_evidence_manifests_org_id", "evidence_manifests", ["org_id"])
    op.create_index("ix_evidence_manifests_incident_id", "evidence_manifests", ["incident_id"])
    op.create_index("ix_evidence_manifests_org_case", "evidence_manifests", ["org_id", "incident_id"])


def downgrade() -> None:
    op.drop_table("evidence_manifests")
    op.drop_table("legal_holds")
