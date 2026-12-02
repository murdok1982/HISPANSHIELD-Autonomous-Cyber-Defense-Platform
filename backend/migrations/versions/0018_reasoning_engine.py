"""evidence reasoning engine (claims, evidence, citation links)

Revision ID: 0018_reasoning_engine
Revises: 0017_knowledge_graph
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0018_reasoning_engine"
down_revision = "0017_knowledge_graph"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "reasoning_claims",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("subject_key", sa.String(length=240), nullable=False),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("claim_type", sa.String(length=20), nullable=False, server_default="unknown"),
        sa.Column("polarity", sa.String(length=10), nullable=False, server_default="asserts"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default=sa.text("0.5")),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="draft"),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("reviewed_by", sa.String(length=64), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="SET NULL"),
        sa.CheckConstraint(
            "claim_type IN ('fact','observed','inference','hypothesis','unknown','contradiction')",
            name="ck_reasoning_claim_type",
        ),
        sa.CheckConstraint(
            "status IN ('draft','in_review','accepted','rejected','needs_review')",
            name="ck_reasoning_claim_status",
        ),
        sa.CheckConstraint("polarity IN ('asserts','denies')", name="ck_reasoning_claim_polarity"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_reasoning_claim_confidence"),
    )
    op.create_index("ix_reasoning_claims_org_id", "reasoning_claims", ["org_id"])
    op.create_index("ix_reasoning_claims_org_status", "reasoning_claims", ["org_id", "status"])
    op.create_index("ix_reasoning_claims_org_subject", "reasoning_claims", ["org_id", "subject_key"])
    op.create_index("ix_reasoning_claims_incident", "reasoning_claims", ["org_id", "incident_id"])

    op.create_table(
        "reasoning_evidence",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("kind", sa.String(length=30), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("source_ref", sa.String(length=500), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("provenance", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("untrusted", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="SET NULL"),
        sa.CheckConstraint(
            "kind IN ('event','alert','asset','vulnerability','indicator','incident','document','external','forensic')",
            name="ck_reasoning_evidence_kind",
        ),
        sa.CheckConstraint(
            "content_hash IS NULL OR content_hash ~ '^[a-f0-9]{64}$'",
            name="ck_reasoning_evidence_hash",
        ),
    )
    op.create_index("ix_reasoning_evidence_org_id", "reasoning_evidence", ["org_id"])
    op.create_index("ix_reasoning_evidence_org_kind", "reasoning_evidence", ["org_id", "kind"])
    op.create_index("ix_reasoning_evidence_org_hash", "reasoning_evidence", ["org_id", "content_hash"])
    op.create_index("ix_reasoning_evidence_incident", "reasoning_evidence", ["org_id", "incident_id"])

    op.create_table(
        "claim_evidence_links",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("claim_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("relation", sa.String(length=20), nullable=False),
        sa.Column("strength", sa.Float(), nullable=False, server_default=sa.text("0.5")),
        sa.Column("citation_valid", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["claim_id"], ["reasoning_claims.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["evidence_id"], ["reasoning_evidence.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("claim_id", "evidence_id", "relation", name="uq_claim_evidence_relation"),
        sa.CheckConstraint("relation IN ('supports','refutes','context')", name="ck_claim_link_relation"),
        sa.CheckConstraint("strength >= 0 AND strength <= 1", name="ck_claim_link_strength"),
    )
    op.create_index("ix_claim_evidence_links_org_id", "claim_evidence_links", ["org_id"])
    op.create_index("ix_claim_links_org_claim", "claim_evidence_links", ["org_id", "claim_id"])


def downgrade() -> None:
    op.drop_table("claim_evidence_links")
    op.drop_table("reasoning_evidence")
    op.drop_table("reasoning_claims")
