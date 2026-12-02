-- Authentication admission is durable across replicas and stores no raw peer or account names.
CREATE TABLE authentication_attempt (
    bucket text PRIMARY KEY CHECK(length(bucket) BETWEEN 1 AND 256),
    window_start timestamptz NOT NULL,
    attempts integer NOT NULL CHECK(attempts BETWEEN 1 AND 1000000)
);
