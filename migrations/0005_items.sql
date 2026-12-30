-- The server only ever sees ciphertext: blob is nonce(24) ‖ AEAD output, so 40 bytes at least.
CREATE TABLE items (
    user_id    uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    item_id    uuid NOT NULL,
    version    bigint NOT NULL CHECK (version >= 1),
    blob       bytea NOT NULL CHECK (length(blob) BETWEEN 40 AND 8192),
    deleted    boolean NOT NULL,
    server_seq bigint NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(), -- for the 90-day trash purge
    PRIMARY KEY (user_id, item_id),
    UNIQUE (user_id, server_seq)
);

-- The per-user sync cursor: bumped on every accepted write.
ALTER TABLE users ADD COLUMN server_seq bigint NOT NULL DEFAULT 0;