# Release

The README names no version: its quick start takes the latest release, which is never a pre-release. What
changes for users of an older version belongs in `docs/migration.md`. The README's headings *Quick start* and
*Check the download* stay: charts that are already published link to them.

Pushing a signed version tag starts `.github/workflows/release.yml`:

    git tag -s v2.0.0-rc.1 -m v2.0.0-rc.1
    git push origin v2.0.0-rc.1

1. The tag has to be new, signed so that GitHub can verify it, on `main`, and, up to a suffix, the
   version in `Cargo.toml`.
2. All checks of CI run.
3. `.github/workflows/build.yml` builds the image for amd64 and arm64, scans it, packages the chart with
   the image's digest, attests both and only then gives the image its version.
4. Both attestations are verified as the README describes, and the GitHub release is
   published with the digests of both in `digests.txt`.

A tag with a suffix, like this one, becomes a pre-release. Make one before the first release and after
every change to these workflows: signing works only on GitHub. Then tag `v2.0.0` in the same way.

Dependabot updates the actions and the images in the `Dockerfile`. The two images named in `build.yml`,
which build the image and list its packages, have to be updated by hand.

## When a step fails

A version is released once it has a GitHub release. Until then `gh run rerun <run> --failed` continues
with what was already built. An image or chart can already be in the registry by then, but an image has
its version only once it is attested.

After the release its tag and `digests.txt` cannot be changed. The registry would still let the
maintainer move a version, so never do that: correct a mistake with a new one.

## What the attestation proves

It is made for SLSA Build Level 3: the build runs in a reusable workflow, on GitHub's own runners, and
the job that signs runs none of the project's files. So a changed Dockerfile or program cannot forge
where it comes from. Two limits:

- The workflow is in this repository. Whoever can push a signed tag here can change it too.
- Nobody has certified the level; it is our own reading of the rules.

## Set up once on GitHub

- Immutable releases: Settings, General, Releases.
- A ruleset for `main`: pull request and the checks of CI required, no force-push.
- A ruleset for tags `v*`: only the maintainer creates them, nobody changes or deletes them.
- Pages: Settings, Pages, source "GitHub Actions". A change of `pages/` on `main` deploys it.
- Private vulnerability reporting, secret scanning with push protection, Dependabot alerts.
- The maintainer's signing key, added to the account as a *signing* key.
- After the first pre-release: both packages public, checked by pulling them logged out.
