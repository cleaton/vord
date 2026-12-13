# CI and releases

Vord uses GitHub Actions on GitHub-hosted runners only. On a public repository this is free.

| Workflow | Runs on | What it does |
|---|---|---|
| [`ci.yml`](../../.github/workflows/ci.yml) | Push to `main`, pull requests, manual | `mise run fmt:check`, `mise run lint`, `mise run test`, and a static musl build on x86_64 and aarch64 |
| [`release.yml`](../../.github/workflows/release.yml) | Push of a `v*` tag | Tests, static builds for both architectures, then (after your approval) a GitHub Release with checksums and a multi-arch image on `ghcr.io` |

CI uses the same `mise.toml` toolchain and tasks you run locally.

## Nothing privileged runs without your approval

The workflows are written so that outside code never sees a credential:

- **Pull requests use `pull_request`, never `pull_request_target`.** A pull request from a fork runs with a read-only `GITHUB_TOKEN` and no secrets.
- **The CI workflow uses no secrets** and has `contents: read` only.
- **Release builds have read-only tokens and no cache.** Only the final `publish` job can write, and it waits in the `release` environment until you approve it.
- **Every action is pinned to a full commit SHA**: GitHub's own actions plus `jdx/mise-action`. Publishing uses the preinstalled `gh` and `docker` CLIs.

The workflow files can't enforce approval on their own. Turn these settings on once, when you create the repository:

1. **Approve outside pull requests before they run.** Settings → Actions → General → *Approval for running fork pull request workflows from contributors* → **Require approval for all external contributors**. Each pull request from someone without write access then waits until you click *Approve and run*. Read the diff first, especially changes to `.github/`, `mise.toml`, `scripts/`, `build.rs` and test files, since CI executes all of them.
2. **Keep the default token read-only.** On the same page, under *Workflow permissions*, choose **Read repository contents and packages permissions** and leave *Allow GitHub Actions to create and approve pull requests* unchecked.
3. **Allow only the pinned actions.** On the same page, under *Actions permissions*, choose *Allow owner, and select non-owner, actions and reusable workflows*. Allow actions created by GitHub, add `jdx/mise-action@*` to the list, and turn on **Require actions to be pinned to a full-length commit SHA**.
4. **Gate releases on your approval.** Settings → Environments → New environment `release`. Add yourself under **Required reviewers**. Under *Deployment branches and tags*, choose *Selected branches and tags* and add the tag pattern `v*`.
5. **Protect `main` and release tags.** Settings → Rules → Rulesets:
   - A branch ruleset for `main`: block force pushes and deletions, and require the `fmt, clippy, tests`, `static build (x86_64)` and `static build (aarch64)` checks to pass.
   - A tag ruleset for `v*`: restrict creation, updates and deletion to you, so only you can start a release.

Required reviewers on environments and rulesets are free on public repositories. On a private repository with the Free plan they need a paid plan, so step 4 and step 5 won't be available there. The release workflow still only runs on tags you push.

## Cutting a release

1. Bump the version, commit, and tag in one step:

   ```bash
   mise run release 0.1.2
   ```

   This checks you're on `main` with no uncommitted changes to tracked files and that the tag is new. It then sets `version` in `[workspace.package]`, refreshes `Cargo.lock`, checks that `vord --version` reports the new version, commits `Release v0.1.2`, and creates the tag. The tag is signed if git has `user.signingkey` set, and annotated otherwise. Nothing is pushed.
2. Push the commit and the tag:

   ```bash
   git push origin main v0.1.2
   ```

   The workflow fails early if the tag doesn't match the workspace version. A tag with a hyphen, such as `v0.2.0-rc.1`, becomes a pre-release and doesn't move the image's `latest` tag.
3. When both builds pass, open the workflow run and **Review deployments → Approve** the `release` environment.

A release publishes:

- `vord-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz` and `vord-vX.Y.Z-aarch64-unknown-linux-musl.tar.gz`: fully static binaries that run on any Linux distribution.
- `SHA256SUMS`.
- `ghcr.io/<owner>/vord:X.Y.Z` (plus `:latest`) for `linux/amd64` and `linux/arm64`. The image contains only `/vord`, built `FROM scratch` and run as a non-root user.
- Signed build-provenance attestations for the tarballs and the image, when the repository is public. GitHub refuses to store attestations for private repositories owned by a user account (organizations on a paid plan can), so the workflow skips those steps while the repository is private. Verify downloads with `SHA256SUMS` until then.

## Verifying a download

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify vord-v0.1.0-x86_64-unknown-linux-musl.tar.gz --repo <owner>/vord
gh attestation verify oci://ghcr.io/<owner>/vord:0.1.0 --repo <owner>/vord
```

## Using the image

As a sidecar, run the image directly:

```bash
docker run --rm -v ./policy.yaml:/etc/vord/policy.yaml:ro -p 8080:8080 \
  ghcr.io/<owner>/vord:0.1.0 run --config /etc/vord/policy.yaml \
  --listen 0.0.0.0:8080 --upstream app:8081
```

To supervise your service, copy the binary into your own image and make it the entrypoint:

```dockerfile
COPY --from=ghcr.io/<owner>/vord:0.1.0 /vord /usr/local/bin/vord
ENTRYPOINT ["/usr/local/bin/vord", "run", "--config", "/etc/vord/policy.yaml", \
            "--listen", "0.0.0.0:8080", "--upstream", "127.0.0.1:8081", "--"]
CMD ["/usr/local/bin/my-service"]
```

## Building a static binary locally

```bash
sudo apt-get install musl-tools cmake file   # once
mise run build:static v0.1.0-dev            # writes dist/
```
