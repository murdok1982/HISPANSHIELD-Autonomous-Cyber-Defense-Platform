"""temporal cyber knowledge graph (entities, aliases, versioned relationships)

Revision ID: 0017_knowledge_graph
Revises: 0016_asset_soft_delete
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0017_knowledge_graph"
down_revision = "0016_asset_soft_delete"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "kg_entities",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_type", sa.String(length=40), nullable=False),
        sa.Column("entity_key", sa.String(length=240), nullable=False),
        sa.Column("label", sa.String(length=300), nullable=False),
        sa.Column("properties", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("confidence", sa.Float(), nullable=False, server_default=sa.text("0.5")),
        sa.Column("provenance", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("revision", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("org_id", "entity_type", "entity_key", name="uq_kg_entities_org_type_key"),
    )
    op.create_index("ix_kg_entities_org_id", "kg_entities", ["org_id"])
    op.create_index("ix_kg_entities_org_type", "kg_entities", ["org_id", "entity_type"])
    op.create_index("ix_kg_entities_org_label", "kg_entities", ["org_id", "label"])
    op.create_index("ix_kg_entities_validity", "kg_entities", ["org_id", "valid_from", "valid_to"])

    op.create_table(
        "kg_entity_revisions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("label", sa.String(length=300), nullable=False),
        sa.Column("properties", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("confidence", sa.Float(), nullable=False, server_default=sa.text("0.5")),
        sa.Column("provenance", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("superseded_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["entity_id"], ["kg_entities.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("entity_id", "revision", name="uq_kg_revision_entity_number"),
    )
    op.create_index("ix_kg_entity_revisions_org_id", "kg_entity_revisions", ["org_id"])
    op.create_index("ix_kg_entity_revisions_entity_id", "kg_entity_revisions", ["entity_id"])
    op.create_index("ix_kg_revisions_org", "kg_entity_revisions", ["org_id", "entity_id"])

    op.create_table(
        "kg_entity_aliases",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("alias_type", sa.String(length=40), nullable=False),
        sa.Column("alias_value", sa.String(length=240), nullable=False),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["entity_id"], ["kg_entities.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("org_id", "alias_type", "alias_value", name="uq_kg_alias_org_type_value"),
    )
    op.create_index("ix_kg_entity_aliases_org_id", "kg_entity_aliases", ["org_id"])
    op.create_index("ix_kg_aliases_entity", "kg_entity_aliases", ["entity_id"])

    op.create_table(
        "kg_relationships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("org_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("relation_type", sa.String(length=40), nullable=False),
        sa.Column("polarity", sa.String(length=10), nullable=False, server_default="asserts"),
        sa.Column("confidence", sa.Float(), nullable=False, server_default=sa.text("0.5")),
        sa.Column("provenance", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("properties", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("evidence_refs", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("supersedes_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_entity_id"], ["kg_entities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_entity_id"], ["kg_entities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["supersedes_id"], ["kg_relationships.id"], ondelete="SET NULL"),
        sa.CheckConstraint("polarity IN ('asserts','denies')", name="ck_kg_rel_polarity"),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name="ck_kg_rel_confidence"),
    )
    op.create_index("ix_kg_relationships_org_id", "kg_relationships", ["org_id"])
    op.create_index("ix_kg_rel_org_source", "kg_relationships", ["org_id", "source_entity_id"])
    op.create_index("ix_kg_rel_org_target", "kg_relationships", ["org_id", "target_entity_id"])
    op.create_index("ix_kg_rel_org_type", "kg_relationships", ["org_id", "relation_type"])
    op.create_index("ix_kg_rel_validity", "kg_relationships", ["org_id", "valid_from", "valid_to"])
    op.create_index(
        "uq_kg_rel_active",
        "kg_relationships",
        ["org_id", "source_entity_id", "relation_type", "target_entity_id", "polarity"],
        unique=True,
        postgresql_where=sa.text("valid_to IS NULL"),
    )


def downgrade() -> None:
    op.drop_table("kg_relationships")
    op.drop_table("kg_entity_aliases")
    op.drop_table("kg_entity_revisions")
    op.drop_table("kg_entities")
