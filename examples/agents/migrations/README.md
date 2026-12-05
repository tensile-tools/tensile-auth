# migrations

The schema of the Errands app's own database. The app applies each file once, in name order, at startup; see `migrate` in [`../db.go`](../db.go). tensile-auth's tables are in a separate database that `sqlitestore` migrates.

## Contents

| Name | What it holds |
|---|---|
| [`001_schema.sql`](001_schema.sql) | Persons, households, memberships, invites, tasks, expenses, attachments, activity, webhooks, and the household of each agent |
| [`002_activity_actor.sql`](002_activity_actor.sql) | Who did each activity entry: the agent and its name, and the person who approved the agent's action |

## See also

- [The Errands example](../../../examples/agents/README.md)
