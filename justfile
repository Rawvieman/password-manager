set dotenv-load

default:
    @just --list

# OPAQUE round trip: TypeScript client against the Rust server half
spike:
    pnpm --filter @password-manager/sdk spike

check:
    cargo fmt --check
    cargo clippy --workspace -- -D warnings

# Apply pending database migrations
migrate:
    sqlx migrate run

# Run the server (start Postgres first with `just db`)
dev:
    cargo run -p server