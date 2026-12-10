# Pent Linux e2e test image
#
# Single-stage: builds pent from source and runs the integration and e2e
# tests in the same environment. The Rust toolchain stays in the image,
# because `cargo test` compiles and links the test binaries at run time.
#
# Build:
#   docker build -t pent-test -f e2e/Dockerfile .
#
# Run the tests:
#   docker run --rm --security-opt seccomp=unconfined \
#     --security-opt apparmor=unconfined \
#     --tmpfs /tmp:exec,mode=1777 --device /dev/fuse pent-test
#
# Pent needs no capability. It needs unprivileged user namespaces, and the
# default seccomp and AppArmor profiles of Docker block unshare(2). Pent
# puts the upper layers of its overlays in /tmp. The kernel does not accept
# an upper layer on overlayfs (the root filesystem of the container), thus
# /tmp must be a tmpfs.
#
# The tests run as a normal user, not as root: root can write to files that
# the tests expect to be protected, and `sudo` does nothing for root.

# Cargo 1.91 or later: .cargo/config.toml sets build.build-dir.
FROM rust:1.91-slim-bookworm

# curl            the network tests (a proxy-aware HTTP client)
# ca-certificates the TLS roots for HTTPS in the curl tests
# sudo            the watch guard test (sudo must not get privileges)
# python3         the tests of the security suites that need a helper
# dbus            /run/dbus/system_bus_socket for the socket tests
# The base image has sh, getent (libc-bin) and the coreutils.
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    sudo \
    python3 \
    dbus \
    jq \
    && rm -rf /var/lib/apt/lists/*

# A system with systemd has a machine ID; the image has none. The test of
# the private machine ID (test_machine_id_is_random_for_each_run) needs it.
RUN dbus-uuidgen --ensure=/etc/machine-id

RUN useradd --create-home tester
# A login session has a runtime directory; the image has no session. The
# test of the runtime directory (test_runtime_dir_masked) needs it.
RUN install -d -m 0700 -o tester -g tester "/run/user/$(id -u tester)"
USER tester
ENV CARGO_HOME=/home/tester/.cargo

WORKDIR /home/tester/pent
COPY --chown=tester:tester . .

# Build before the CMD step, so that the CMD step only runs the tests.
RUN cargo build --workspace --tests

# Every test of the workspace, not only the tests of the pent binary: the
# security and the hardening suites prove the containment, and they ran on
# no machine of the CI before. The tests run in parallel with the default
# number of threads.
#
# PENT_REQUIRE_ALL_TESTS makes a skip a failure: the container has each
# tool that the tests need, so a skip means that a test stopped to work.
#
# The run does not use --include-ignored: an ignored test holds the proof
# of a finding that is open, so it fails by design.
#
# `--nocapture` keeps the lines that a test prints. A test of the PID
# namespace prints `SKIP (container)` with its reason, because the kernel
# gives no private `proc` mount here (see LS-3 in
# docs/security/linux-sandbox.md). A skip that nobody can read is not a
# loud skip.
ENV PENT_REQUIRE_ALL_TESTS=1
CMD ["cargo", "test", "--workspace", "--no-fail-fast", "--", "--nocapture"]
