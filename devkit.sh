# The values of this project for devkit (the fuzz, mutants and sweep tools
# of rust-scaffolding). Its README lists each variable and each function.
# docs/testing/fuzzing-and-coverage.md and docs/testing/mutation.md tell
# how pent uses them.
DEVKIT_PROJECT=pent

# .cargo/config.toml puts the build output in ~/.cargo/build. The fuzz
# builds keep it in the state of devkit, with the rest of their output.
fuzz_prepare() {
    export CARGO_BUILD_BUILD_DIR="$FUZZ_STATE/target/build"
}

mutants_backend_native() {
    # Each mutant runs the unit tests of its crate only: the tests of the
    # library, and of the binary of pent. The suites in crates/*/tests
    # start real sandboxes, servers and pentd, which take minutes for each
    # mutant. A filter, not `--lib`: `--lib` fails at once on pent, which
    # has no library, and each mutant there would count as caught.
    BACKEND_ARGS=(
        --cargo-test-arg=-E "--cargo-test-arg=kind(lib) | kind(bin)"
        --cargo-test-arg=--no-tests=pass
    )
}
