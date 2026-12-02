"""external audit checkpoint anchors (trust center)

Revision ID: 0023_trust_anchors
Revises: 0022_compliance_intel
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0023_trust_anchors"
down_revision = "0022_compliance_intel"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_checkpoint_anchors",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("checkpoint_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("anchor_type", sa.String(length=20), nullable=False),
        sa.Column("external_id", sa.String(length=300), nullable=False),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="recorded"),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("anchored_by", sa.String(length=120), nullable=True),
        sa.Column("anchored_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_by", sa.String(length=120), nullable=True),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["checkpoint_id"], ["audit_checkpoints.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("checkpoint_id", "external_id", name="uq_anchor_checkpoint_external"),
        sa.CheckConstraint(
            "anchor_type IN ('file','worm','http','ledger','manual')", name="ck_anchor_type"
        ),
        sa.CheckConstraint(
            "status IN ('recorded','verified','mismatch','failed')", name="ck_anchor_status"
        ),
    )
    op.create_index("ix_audit_checkpoint_anchors_org_id", "audit_checkpoint_anchors", ["org_id"])
    op.create_index("ix_audit_checkpoint_anchors_checkpoint_id", "audit_checkpoint_anchors", ["checkpoint_id"])
    op.create_index("ix_audit_anchors_org_created", "audit_checkpoint_anchors", ["org_id", "created_at"])


def downgrade() -> None:
    op.drop_table("audit_checkpoint_anchors")
