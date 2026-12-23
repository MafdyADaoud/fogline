-- Incidents matched to modules, written by `fogline incident sync`.
-- Counted separately from `signals`, so an incident nobody in the team can be credited for still
-- raises a module's criticality and shows up in the on-call brief.
-- Holds provider IDs and timestamps only: never titles, descriptions, or who resolved it.

CREATE TABLE IF NOT EXISTS module_incidents (
    module_id TEXT NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
    incident_ref TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    PRIMARY KEY (module_id, incident_ref)
);

CREATE INDEX IF NOT EXISTS idx_module_incidents_module_time
    ON module_incidents(module_id, occurred_at);
