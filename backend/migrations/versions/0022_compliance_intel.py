"""compliance intelligence (NIS2 tracker, RoPA, DPIA, evidence expiry)

Revision ID: 0022_compliance_intel
Revises: 0021_forensic_governance
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0022_compliance_intel"
down_revision = "0021_forensic_governance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "nis2_notifications",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="draft"),
        sa.Column("authority", sa.String(length=200), nullable=True),
        sa.Column("reference", sa.String(length=200), nullable=True),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("early_warning_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("notification_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("final_report_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("early_warning_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notification_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("final_report_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("late", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("evidence_refs", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("org_id", "incident_id", name="uq_nis2_org_incident"),
        sa.CheckConstraint(
            "status IN ('draft','early_warning','notification','final_report','closed')",
            name="ck_nis2_status",
        ),
    )
    op.create_index("ix_nis2_notifications_org_id", "nis2_notifications", ["org_id"])
    op.create_index("ix_nis2_notifications_incident_id", "nis2_notifications", ["incident_id"])
    op.create_index("ix_nis2_org_status", "nis2_notifications", ["org_id", "status"])
    op.create_index("ix_nis2_org_due", "nis2_notifications", ["org_id", "notification_due_at"])

    op.create_table(
        "processing_activities",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False),
        sa.Column("lawful_basis", sa.String(length=40), nullable=False),
        sa.Column("data_categories", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("data_subjects", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("recipients", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("international_transfers", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("transfer_safeguards", sa.Text(), nullable=True),
        sa.Column("retention_period", sa.String(length=200), nullable=False),
        sa.Column("security_measures", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("controller", sa.String(length=200), nullable=False),
        sa.Column("dpo", sa.String(length=200), nullable=True),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="draft"),
        sa.Column("review_due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("org_id", "name", name="uq_ropa_org_name"),
        sa.CheckConstraint("status IN ('draft','active','archived')", name="ck_ropa_status"),
    )
    op.create_index("ix_processing_activities_org_id", "processing_activities", ["org_id"])
    op.create_index("ix_ropa_org_status", "processing_activities", ["org_id", "status"])
    op.create_index("ix_ropa_org_review", "processing_activities", ["org_id", "review_due_at"])

    op.create_table(
        "dpia_assessments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("processing_activity_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("necessity_assessment", sa.Text(), nullable=False),
        sa.Column("risks", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("mitigations", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("residual_risk", sa.String(length=20), nullable=False, server_default="medium"),
        sa.Column("residual_risk_score", sa.Float(), nullable=False, server_default=sa.text("0")),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="draft"),
        sa.Column("reviewed_by", sa.String(length=120), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_by", sa.String(length=120), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reject_reason", sa.Text(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["processing_activity_id"], ["processing_activities.id"], ondelete="SET NULL"),
        sa.CheckConstraint(
            "status IN ('draft','in_review','approved','rejected')",
            name="ck_dpia_status",
        ),
        sa.CheckConstraint(
            "residual_risk IN ('low','medium','high','critical')",
            name="ck_dpia_residual_risk",
        ),
    )
    op.create_index("ix_dpia_assessments_org_id", "dpia_assessments", ["org_id"])
    op.create_index("ix_dpia_org_status", "dpia_assessments", ["org_id", "status"])
    op.create_index("ix_dpia_org_processing", "dpia_assessments", ["org_id", "processing_activity_id"])

    op.add_column("control_evidence_links", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("control_evidence_links", sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("control_evidence_links", sa.Column("verified_by", sa.String(length=120), nullable=True))
    op.create_index("ix_control_evidence_expiry", "control_evidence_links", ["org_id", "expires_at"])


def downgrade() -> None:
    op.drop_index("ix_control_evidence_expiry", table_name="control_evidence_links")
    op.drop_column("control_evidence_links", "verified_by")
    op.drop_column("control_evidence_links", "verified_at")
    op.drop_column("control_evidence_links", "expires_at")
    op.drop_table("dpia_assessments")
    op.drop_table("processing_activities")
    op.drop_table("nis2_notifications")
