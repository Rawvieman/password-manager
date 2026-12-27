CREATE TABLE ke1_attempts (
    email      text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ke1_attempts_email ON ke1_attempts (email, created_at);