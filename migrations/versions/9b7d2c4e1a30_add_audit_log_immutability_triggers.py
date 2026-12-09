"""Add PostgreSQL BEFORE UPDATE and BEFORE DELETE immutability triggers on audit_logs

Revision ID: 9b7d2c4e1a30
Revises: 4149add8f5e0
Create Date: 2026-12-08 17:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '9b7d2c4e1a30'
down_revision = '4149add8f5e0'
branch_labels = None
depends_on = None


def upgrade():
    """Install PostgreSQL triggers prohibiting UPDATE and DELETE on audit_logs."""
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    op.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                RAISE EXCEPTION 'audit_logs is append-only; % operations are prohibited.', TG_OP
                    USING ERRCODE = '42501';
            END;
            $$;
            """
        )
    )
    op.execute(
        sa.text(
            """
            DROP TRIGGER IF EXISTS trg_audit_logs_prevent_update ON audit_logs;
            CREATE TRIGGER trg_audit_logs_prevent_update
            BEFORE UPDATE ON audit_logs
            FOR EACH ROW
            EXECUTE FUNCTION prevent_audit_log_mutation();
            """
        )
    )
    op.execute(
        sa.text(
            """
            DROP TRIGGER IF EXISTS trg_audit_logs_prevent_delete ON audit_logs;
            CREATE TRIGGER trg_audit_logs_prevent_delete
            BEFORE DELETE ON audit_logs
            FOR EACH ROW
            EXECUTE FUNCTION prevent_audit_log_mutation();
            """
        )
    )


def downgrade():
    """Safely remove audit_logs immutability triggers without deleting audit records."""
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    op.execute(
        sa.text("DROP TRIGGER IF EXISTS trg_audit_logs_prevent_delete ON audit_logs;")
    )
    op.execute(
        sa.text("DROP TRIGGER IF EXISTS trg_audit_logs_prevent_update ON audit_logs;")
    )
    op.execute(sa.text("DROP FUNCTION IF EXISTS prevent_audit_log_mutation();"))
