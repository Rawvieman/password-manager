CREATE TABLE login_attempts (
    login_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid REFERENCES users ON DELETE CASCADE, -- NULL for an unknown email
    state      bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY CHECK (length(token_hash) = 32), -- SHA-256 of the bearer token
    user_id    uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);