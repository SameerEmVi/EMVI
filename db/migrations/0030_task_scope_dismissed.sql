-- Dismissed task-scope rows: an operator can hide a pending (unapproved) scope
-- entry from the approval banner without approving it. Dismissal grants nothing
-- (egress still reads approved_by_operator=true AND expanded=false only), so a
-- dismissed row stays deny-by-default; it just stops the banner from re-prompting.
--
-- Durable on purpose: the agent re-adds coverage with ON CONFLICT DO NOTHING, so
-- a dismissed row keeps its flag and does not reappear. Operator approval of the
-- same entry clears it (AddOperatorScope sets dismissed=FALSE), so a dismissal is
-- never a one-way door.
ALTER TABLE task_scope ADD COLUMN IF NOT EXISTS dismissed BOOLEAN NOT NULL DEFAULT FALSE;
