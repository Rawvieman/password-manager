-- Signed-in devices (spec 4.4.2): sessions and stay-unlocked keys carry the id a device picks
-- once, and a name for the list. Existing rows have neither: they end, and those devices sign in again.
DELETE FROM sessions;
DELETE FROM device_keys;
ALTER TABLE sessions
    ADD COLUMN device_id   uuid NOT NULL,
    ADD COLUMN device_name text NOT NULL CHECK (length(device_name) BETWEEN 1 AND 64),
    ADD COLUMN last_used   timestamptz NOT NULL DEFAULT now();
ALTER TABLE device_keys
    ADD COLUMN device_id   uuid NOT NULL,
    ADD COLUMN device_name text NOT NULL;
