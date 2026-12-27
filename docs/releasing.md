# Releasing

Every push to a long-lived branch builds the command line and the installers for Linux, Windows and
macOS, then publishes them:

| Branch | Environment | Published as |
|---|---|---|
| `dev` | development | `nightly`, a pre-release replaced each time |
| `staging` | staging | `beta`, a pre-release replaced each time |
| `main` | production | `vX.Y.Z`, once per version |

## A new version

1. List the changes under "Unreleased" in `CHANGELOG.md`, on `dev`.
2. Run the "Version bump" workflow with `patch`, `minor` or `major`. It opens a pull request to `dev`.
   GitHub does not start CI on pull requests opened by a workflow: close and reopen it.
3. Merge it, then merge `dev` into `staging`, and `staging` into `main`, with pull requests.
4. On `main`, the "Release" workflow builds the binaries, tags the version and publishes the release.

The bump also works locally: `python scripts/bump_version.py minor`.

## Updates of installed applications

Applications read `latest.json` in the latest release, never in a pre-release. The "Release" workflow
writes it with the signature of each file, made with the secret `TAURI_SIGNING_PRIVATE_KEY`. The
public half is in `apps/desktop/src-tauri/tauri.conf.json`. **If the private key is lost, installed
applications refuse every later update**: keep a copy outside GitHub, which never shows it again.

"Try the published application" also builds version 0.0.1 and lets it update itself to the release.

## Repository settings

Once, by an administrator:

```sh
gh api repos/Prismo-Studio/octetry/rulesets --input .github/rulesets/branches.json
gh api repos/Prismo-Studio/octetry/rulesets --input .github/rulesets/tags.json
```

- Settings → Actions → General: allow GitHub Actions to create pull requests.
- Settings → Security: enable private vulnerability reporting.

The rulesets require a pull request and every CI job, and forbid force pushes and deletions. They
require no approval, since a sole maintainer could not approve their own work. Raise
`required_approving_review_count` when a second maintainer joins.
