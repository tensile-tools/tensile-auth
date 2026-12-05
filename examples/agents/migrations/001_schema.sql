-- 001_schema.sql: the Errands tables. tensile-auth keeps its own tables
-- in a separate database; persons.auth_id links the two.

-- A person is the app's row for one tensile-auth user. email is NULL for
-- a passkey sign-up, which has no address.
CREATE TABLE persons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    auth_id TEXT UNIQUE,
    email TEXT UNIQUE,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE households (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_by INTEGER NOT NULL REFERENCES persons(id),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE memberships (
    household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    person_id INTEGER NOT NULL REFERENCES persons(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner','adult','kid')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    PRIMARY KEY (household_id, person_id)
);

CREATE TABLE invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('adult','kid','owner')),
    token TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_by INTEGER NOT NULL REFERENCES persons(id)
);

CREATE TABLE tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    assignee_id INTEGER REFERENCES persons(id),
    due_date TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','done','paid')),
    overdue INTEGER NOT NULL DEFAULT 0,
    amount_cents INTEGER,
    recurrence TEXT NOT NULL DEFAULT '',      -- for example "every Monday"
    recurrence_kind TEXT NOT NULL DEFAULT ''  -- '', 'weekly', or 'monthly'
        CHECK (recurrence_kind IN ('','weekly','monthly')),
    recurrence_day INTEGER NOT NULL DEFAULT 0, -- weekday 0-6 or day of month 1-31
    completed_at TEXT,
    created_by INTEGER NOT NULL REFERENCES persons(id),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE expenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    task_id INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
    paid_by INTEGER NOT NULL REFERENCES persons(id),
    amount_cents INTEGER NOT NULL,
    split_with TEXT NOT NULL DEFAULT 'all',   -- 'all' or a JSON array of person IDs
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    task_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE,
    expense_id INTEGER REFERENCES expenses(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    disk_path TEXT NOT NULL,                  -- relative to the uploads directory
    content_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    uploaded_by INTEGER NOT NULL REFERENCES persons(id),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    person_id INTEGER REFERENCES persons(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE webhooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    created_by INTEGER NOT NULL REFERENCES persons(id),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

-- The household each agent may work in. tensile-auth scopes say what an
-- agent may do; which household it may do it in is the app's rule.
CREATE TABLE agent_households (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    household_id INTEGER NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    created_by INTEGER NOT NULL REFERENCES persons(id),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE INDEX idx_tasks_household ON tasks(household_id);
CREATE INDEX idx_expenses_household ON expenses(household_id);
CREATE INDEX idx_activity_household ON activity(household_id, id DESC);
CREATE INDEX idx_memberships_person ON memberships(person_id);
CREATE INDEX idx_agent_households_household ON agent_households(household_id);
