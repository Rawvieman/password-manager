CREATE TABLE pairings (
    pair_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(), -- 122 random bits: N's only credential
    user_id    uuid REFERENCES users ON DELETE CASCADE,    -- NULL for an unknown email; never completes
    commit     bytea NOT NULL CHECK (length(commit) = 32), -- SHA-256 over N's key and nonce
    n_o        bytea CHECK (length(n_o) = 32),             -- O's nonce
    pk         bytea CHECK (length(pk) = 1216),            -- N's X-Wing public key, revealed after n_o
    n_n        bytea CHECK (length(n_n) = 32),             -- N's nonce, revealed with pk
    ct         bytea CHECK (length(ct) = 1120),            -- X-Wing ciphertext from O
    sealed     bytea CHECK (length(sealed) <= 128),        -- account_secret and vk_epoch, sealed to N
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX pairings_user ON pairings (user_id, created_at);

-- Every /pair/start, known email or not, for the 5-per-hour limit.
CREATE TABLE pair_starts (
    email      text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX pair_starts_email ON pair_starts (email, created_at);