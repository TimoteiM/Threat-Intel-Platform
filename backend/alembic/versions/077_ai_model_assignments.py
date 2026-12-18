"""Which model answers which job, chosen in Settings rather than in .env.

Six modules in this app construct a model client, and every one of them
resolved its model identically: `settings.openai_model` first,
`settings.anthropic_model` as fallback, each with its own hardcoded copy of the
same two literals. Two environment variables decided the model for every job in
the platform, from a one-call email interpretation to the multi-iteration
indicator loop — so "cheap model for ingested alert triage, better model for
the case story an analyst asked for" was not expressible, and changing either
meant editing `.env` and restarting the api, the worker and beat.

This table records the choice per job. It is small and will stay small: one
row per purpose in `ai_model_registry.PURPOSES`, eight of them at the time of
writing, and `resolve()` reads at most one row per model call — negligible
beside the call it precedes, which is why there is no cache to go stale and a
choice made in Settings takes effect on the next alert.

**Empty is the correct initial state.** No rows are seeded. A purpose with no
row resolves to exactly what it resolved to before this migration, from the
same env vars, so applying it changes no behaviour anywhere — the feature is
inert until somebody chooses something. Seeding the current defaults would
instead have written today's env values into the database as if they had been
chosen, and a later `.env` edit would then silently skip every job.

`model` is nullable on purpose: a row naming a vendor with a null model means
"run this job on that vendor, whatever model it is set to", which is a
different instruction from pinning an id and has to survive as one.

Revision ID: 077
Revises: 076
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = "077"
down_revision = "076"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ai_model_assignments",
        sa.Column(
            "id", UUID(as_uuid=True), primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("purpose", sa.String(64), nullable=False),
        sa.Column("vendor", sa.String(32), nullable=False),
        # Null means "this vendor's configured model", not "no model".
        sa.Column("model", sa.String(128), nullable=True),
        sa.Column("updated_by", sa.String(255), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("purpose", name="uq_ai_model_assignment_purpose"),
    )
    # The unique constraint is the only index this needs: every read is either
    # "the row for this purpose" or the whole table, which is eight rows.


def downgrade() -> None:
    op.drop_table("ai_model_assignments")
