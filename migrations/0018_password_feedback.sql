-- Only account counters are retained, never password preview inputs or estimates.
CREATE TABLE password_feedback_limit (
 person_id uuid PRIMARY KEY REFERENCES person(id),
 window_start timestamptz NOT NULL,
 requests smallint NOT NULL CHECK(requests BETWEEN 1 AND 30)
);
