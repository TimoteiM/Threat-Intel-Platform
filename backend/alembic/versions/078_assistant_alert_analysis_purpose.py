"""Carry the manual-alert model choice onto the assistant's own job.

`assistant_alert_analysis` was split out of `alert_analysis_manual` on
2026-12-28. Before the split, an analyst pasting logs into the AI assistant ran
under `alert_analysis_manual` by fallback in `AssistantService.run_session`, so
whatever model was chosen for the Alert body investigation page was also the
model answering the assistant — 4,453 sessions all-time and 302 in the last
fourteen days, against 158 from the pipeline in the same period.

The split gives that job its own dropdown. Done naively it also **demotes it**:
a purpose with no assignment resolves to the deployment default, so on this
deployment the assistant would have dropped from the `gpt-6-sol` an
administrator deliberately chose to the `OPENAI_MODEL` default, silently, at
the moment it gained a setting. A migration that hands a job a worse model than
it was running is a regression wearing a feature's clothes.

So the previous effective choice is written forward. Three properties, because
each one has been got wrong here before:

* **Promote only, never demote.** The row is inserted only when
  `alert_analysis_manual` actually has one. No assignment meant the job was
  already running the deployment default, and the new purpose resolves to that
  same default on its own — writing a row would pin today's default and stop it
  tracking `OPENAI_MODEL`, which is a change, not a carry-forward.
* **Re-runnable.** `ON CONFLICT DO NOTHING` against the unique constraint on
  `purpose`. If this has already run, or an administrator has since chosen
  something for the assistant, their choice wins — a migration must never
  overwrite a human's later decision.
* **Resolved against the data, not against what the code said at the time.**
  The source row is read at migration time rather than hardcoded, because this
  file executes long after it was written.

Downgrade removes only the row this created, and only if it is still identical
to the one it was copied from — if it has been edited since, it is no longer
this migration's to delete.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "078"
down_revision = "077"
branch_labels = None
depends_on = None

_SOURCE = "alert_analysis_manual"
_TARGET = "assistant_alert_analysis"


def upgrade() -> None:
    op.execute(
        sa.text(
            """
            INSERT INTO ai_model_assignments (purpose, vendor, model, updated_by)
            SELECT :target, vendor, model,
                   COALESCE(updated_by, '') || ' (carried to the assistant job by 078)'
            FROM ai_model_assignments
            WHERE purpose = :source
            ON CONFLICT ON CONSTRAINT uq_ai_model_assignment_purpose DO NOTHING
            """
        ).bindparams(target=_TARGET, source=_SOURCE)
    )


def downgrade() -> None:
    op.execute(
        sa.text(
            """
            DELETE FROM ai_model_assignments t
            WHERE t.purpose = :target
              AND EXISTS (
                  SELECT 1 FROM ai_model_assignments s
                  WHERE s.purpose = :source
                    AND s.vendor = t.vendor
                    AND s.model IS NOT DISTINCT FROM t.model
              )
            """
        ).bindparams(target=_TARGET, source=_SOURCE)
    )
