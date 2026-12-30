-- "Stay unlocked on this device": the server half of a browser's saved unlock.
-- The browser keeps the vault key encrypted under `key`; the server keeps `key`.
CREATE TABLE device_keys (
    token_hash bytea PRIMARY KEY CHECK (length(token_hash) = 32), -- SHA-256 of the browser's device token
    user_id    uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    key        bytea NOT NULL CHECK (length(key) = 32),
    last_used  timestamptz NOT NULL DEFAULT now()
);