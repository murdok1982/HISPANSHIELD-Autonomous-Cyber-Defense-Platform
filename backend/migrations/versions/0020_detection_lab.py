"""detection laboratory (datasets, rule versions, backtests)

Revision ID: 0020_detection_lab
Revises: 0019_agent_runtime
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0020_detection_lab"
down_revision = "0019_agent_runtime"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "detection_datasets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("kind", sa.String(length=20), nullable=False, server_default="backtest"),
        sa.Column("event_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("labels", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("org_id", "name", name="uq_detection_dataset_org_name"),
        sa.CheckConstraint("kind IN ('backtest','validation','synthetic')", name="ck_detection_dataset_kind"),
    )
    op.create_index("ix_detection_datasets_org_id", "detection_datasets", ["org_id"])
    op.create_index("ix_detection_datasets_org_kind", "detection_datasets", ["org_id", "kind"])

    op.create_table(
        "detection_rule_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rule_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("definition", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="draft"),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("backtest_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("approved_by", sa.String(length=64), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("rule_id", "version", name="uq_detection_version_rule_number"),
        sa.CheckConstraint(
            "status IN ('draft','testing','approved','rejected','retired')",
            name="ck_detection_version_status",
        ),
    )
    op.create_index("ix_detection_rule_versions_org_id", "detection_rule_versions", ["org_id"])
    op.create_index("ix_detection_versions_org_rule", "detection_rule_versions", ["org_id", "rule_id"])

    op.create_table(
        "detection_backtests",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rule_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rule_version_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("dataset_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("definition_hash", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="passed"),
        sa.Column("samples", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("labelled_samples", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("confusion", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("metrics", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("matched_event_ids", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("duration_ms", sa.Float(), nullable=False, server_default=sa.text("0")),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["rule_version_id"], ["detection_rule_versions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["dataset_id"], ["detection_datasets.id"], ondelete="CASCADE"),
        sa.CheckConstraint("status IN ('passed','failed','invalid')", name="ck_detection_backtest_status"),
    )
    op.create_index("ix_detection_backtests_org_id", "detection_backtests", ["org_id"])
    op.create_index("ix_detection_backtests_org_rule", "detection_backtests", ["org_id", "rule_id"])
    op.create_index("ix_detection_backtests_org_created", "detection_backtests", ["org_id", "created_at"])

    op.create_foreign_key(
        "fk_detection_version_backtest",
        "detection_rule_versions",
        "detection_backtests",
        ["backtest_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint("fk_detection_version_backtest", "detection_rule_versions", type_="foreignkey")
    op.drop_table("detection_backtests")
    op.drop_table("detection_rule_versions")
    op.drop_table("detection_datasets")
