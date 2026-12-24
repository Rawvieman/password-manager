default:
    @just --list

# OPAQUE round trip: TypeScript client against the Rust server half
spike:
    pnpm --filter @password-manager/sdk spike

check:
    cargo fmt --check
    cargo clippy --workspace -- -D warnings