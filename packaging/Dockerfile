# Release image: just the static `vord` binary, nothing else (no shell, no libc).
# Built by .github/workflows/release.yml from prebuilt binaries in dist/docker/.
#
# Sidecar:    run this image directly with `run --config ... --upstream ...`.
# Supervisor: copy the binary into your service image and make it the entrypoint:
#   COPY --from=ghcr.io/<owner>/vord:<version> /vord /usr/local/bin/vord
#   ENTRYPOINT ["/usr/local/bin/vord", "run", "--config", "/etc/vord/policy.yaml", ..., "--"]
FROM scratch
ARG TARGETARCH
COPY --chmod=0755 vord-${TARGETARCH} /vord
USER 65532:65532
ENTRYPOINT ["/vord"]
CMD ["--help"]
