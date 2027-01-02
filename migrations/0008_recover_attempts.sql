-- Every /recover/start and /recover/finish, known email or not, for the hourly limit
CREATE TABLE recover_attempts (
    email      text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX recover_attempts_email ON recover_attempts (email, created_at);