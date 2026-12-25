CREATE TABLE users (
    user_id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email          text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) BETWEEN 1 AND 254),
    opaque_record  bytea NOT NULL,
    wrapped_vk     bytea NOT NULL CHECK (length(wrapped_vk) = 72),
    vk_epoch       integer NOT NULL DEFAULT 0 CHECK (vk_epoch >= 0),
    recovery_hash  bytea NOT NULL CHECK (length(recovery_hash) = 32),
    recovery_epoch integer NOT NULL DEFAULT 0 CHECK (recovery_epoch >= 0),
    created_at     timestamptz NOT NULL DEFAULT now()
);