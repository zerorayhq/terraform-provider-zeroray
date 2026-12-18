# Releasing the ZeroRay provider

Steps for a maintainer to publish a release to the OpenTofu registry and, optionally, the Terraform registry. Steps 1
to 4 and 7 to 8 are done once; a later release needs only step 5 (tag) and step 6 (publish the draft).

Run the commands in one terminal session, from a clone of `zerorayhq/terraform-provider-zeroray`, with `gh` (signed
in as an owner of the `zerorayhq` organization), `git`, `jq` and `gpg` 2.2 or later. The blocks work in bash and zsh
on Linux and macOS.

```sh
REPO=zerorayhq/terraform-provider-zeroray
```

## What the release workflow does

`.github/workflows/release.yml` runs when a tag `v*` is pushed:

1. The job `Admin API pinned to a release tag` fails the release unless `ref` in `api/openapi/SOURCE` is a `v*` tag of
   `zerorayhq/zeroray` (not a branch or a bare commit).
2. `ci.yml` (build, vet, lint, unit tests with OpenTofu and Terraform, generated-code check) and `acceptance.yml`
   (ZeroRay on k3d, `TestAcc*`, the examples) run for the tagged commit.
3. Only when both pass, the job `goreleaser` starts in the GitHub environment `release`, imports the key from the
   environment secrets `GPG_PRIVATE_KEY` and `PASSPHRASE` and runs GoReleaser, which creates a **draft** GitHub release
   with the assets both registries read:
   - `terraform-provider-zeroray_<version>_<os>_<arch>.zip` for darwin, linux, freebsd and windows (amd64, arm64,
     386 and arm where they apply), each with the binary `terraform-provider-zeroray_v<version>`, `LICENSE`,
     `THIRD_PARTY_NOTICES.md` and `third_party_licenses/`;
   - `terraform-provider-zeroray_<version>_SHA256SUMS`, the SHA-256 sums of the zips and the manifest;
   - `terraform-provider-zeroray_<version>_SHA256SUMS.sig`, a binary detached GPG signature of the sums;
   - `terraform-provider-zeroray_<version>_manifest.json`, a copy of `terraform-registry-manifest.json` (plugin
     protocol version `6.0`).

The registries ignore drafts, so nothing is public until step 6.

## 1. Create the release key

Use **RSA 4096**: the Terraform registry accepts only RSA and DSA keys; the OpenTofu registry accepts RSA and also
ed25519, so one RSA key serves both. The OpenTofu registry warns about expired keys at submission, so give the key an
expiry and extend it before it ends. Replace the name and address with the project's release identity (the OpenTofu
registry prefers a key with an email address).

The key files go to a private temporary directory outside the clone, so they cannot be committed by mistake.

```sh
KEY_UID="ZeroRay releases <releases@example.com>"   # replace
gpg --quick-generate-key "$KEY_UID" rsa4096 sign 3y  # asks for a passphrase
FPR=$(gpg --list-secret-keys --with-colons "$KEY_UID" | awk -F: '$1 == "fpr" {print $10; exit}')
echo "$FPR"
KEYDIR=$(umask 077; mktemp -d)
(umask 077
 gpg --armor --export "$FPR" > "$KEYDIR/zeroray-release-key.asc"   # public key, for the registries
 gpg --armor --export-secret-keys "$FPR" > "$KEYDIR/zeroray-release-key.private.asc")
ls -l "$KEYDIR"
```

Keep a backup of the private key and its passphrase in the project's password manager. A lost key means registering
a new one.

## 2. Create the environment `release` and store the key

Only the job that signs releases can read the key. The environment accepts deployments from `v*` tags only and needs
your approval for each release.

```sh
ME=$(gh api user --jq .id)
gh api -X PUT "repos/$REPO/environments/release" --input - <<EOF
{"reviewers": [{"type": "User", "id": $ME}],
 "deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
EOF
gh api -X POST "repos/$REPO/environments/release/deployment-branch-policies" -f name='v*' -f type=tag

gh secret set GPG_PRIVATE_KEY --env release --repo "$REPO" < "$KEYDIR/zeroray-release-key.private.asc"
printf 'Key passphrase: '; stty -echo; IFS= read -r P; stty echo; echo
printf '%s' "$P" | gh secret set PASSPHRASE --env release --repo "$REPO"; unset P
rm -P "$KEYDIR/zeroray-release-key.private.asc" 2>/dev/null || shred -u "$KEYDIR/zeroray-release-key.private.asc"
gh secret list --env release --repo "$REPO"   # GPG_PRIVATE_KEY and PASSPHRASE
```

## 3. Create `main` and make it the default branch

After the pull request into `claude/project-thread-5y1ea2` is merged:

```sh
SHA=$(gh api "repos/$REPO/git/ref/heads/claude/project-thread-5y1ea2" --jq .object.sha)
gh api -X POST "repos/$REPO/git/refs" -f ref=refs/heads/main -f sha="$SHA"
gh api -X PATCH "repos/$REPO" -f default_branch=main \
  -f description="OpenTofu and Terraform provider for ZeroRay, the self-hosted clientless zero-trust access gateway"
gh api "repos/$REPO" --jq .default_branch   # main
```

Once `main` is the default branch, the `push: branches: ["claude/**"]` trigger in `.github/workflows/acceptance.yml`
can be removed (`workflow_dispatch` then works from `main`).

Protect the release tags with a ruleset, so that only repository admins can create, move or delete `v*` tags
(the environment above already refuses deployments from other refs):

```sh
gh api -X POST "repos/$REPO/rulesets" --input - <<'JSON'
{"name": "release tags", "target": "tag", "enforcement": "active",
 "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
 "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}, {"type": "non_fast_forward"}],
 "bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]}
JSON
```

`actor_id` 5 is the repository role Admin, so the tag push in step 5 must come from an admin.

## 4. Make your organization membership public

The OpenTofu registry accepts a signing key for `zerorayhq` only from a **public** member of the organization:

```sh
gh api -X PUT "orgs/zerorayhq/public_members/$(gh api user --jq .login)"
```

## 5. Tag the release

Before tagging, make sure `api/openapi/SOURCE` pins a ZeroRay release tag (`ref=v...`); if it does not, run
`scripts/refresh-admin-api.sh <ZeroRay tag>` and merge the result first, or the release workflow fails.

```sh
git fetch origin && git switch main && git pull --ff-only
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
gh run list --repo "$REPO" --workflow release.yml --limit 1
```

The run takes up to about an hour (acceptance on k3d). When `CI` and `Acceptance` have passed, the job
`Build, sign and draft the release` waits for your approval: open the run (`gh run view --web --repo "$REPO" <run id>`)
and choose **Review deployments**, **release**, **Approve and deploy**.

## 6. Check and publish the draft release

```sh
mkdir -p /tmp/zr-release && cd /tmp/zr-release
gh release download v0.1.0 --repo "$REPO" --pattern '*SHA256SUMS*' --pattern '*manifest.json' --pattern '*linux_amd64.zip'
gpg --verify terraform-provider-zeroray_0.1.0_SHA256SUMS.sig terraform-provider-zeroray_0.1.0_SHA256SUMS
shasum -a 256 --ignore-missing -c terraform-provider-zeroray_0.1.0_SHA256SUMS
gh release view v0.1.0 --repo "$REPO" --json assets --jq '.assets[].name'   # 13 zips, SHA256SUMS, .sig, manifest
gh release edit v0.1.0 --repo "$REPO" --draft=false --latest \
  --notes "First release. Supports ZeroRay releases that serve Admin API v1, info.version 1.0.0 or later (ZeroRay v0.1.0 and later). See CHANGELOG.md."
```

## 7. Submit to the OpenTofu registry

The OpenTofu registry takes submissions only through its GitHub issue forms in the browser, not through the API or
`gh issue create`. Submit the key first, then the provider.

1. **Signing key**: open <https://github.com/opentofu/registry/issues/new?template=provider_key.yml> and fill in
   - Provider Namespace: `zerorayhq`
   - Provider Name: `zeroray` (or leave it empty to use the key for every provider of the organization)
   - tick "I have made my membership public" (step 4)
   - Provider GPG Key: the content of `"$KEYDIR/zeroray-release-key.asc"`
2. **Provider**: open <https://github.com/opentofu/registry/issues/new?template=provider.yml> and enter
   - Provider Repository: `zerorayhq/terraform-provider-zeroray`

A bot validates each issue and comments on it; the OpenTofu team then approves it. Later releases are picked up
automatically. Check that the version is listed and installs signed:

```sh
curl -s https://registry.opentofu.org/v1/providers/zerorayhq/zeroray/versions | jq -r '.versions[].version'
mkdir -p /tmp/zr-init && cd /tmp/zr-init && cat > main.tf <<'EOF'
terraform {
  required_providers {
    zeroray = { source = "zerorayhq/zeroray", version = "0.1.0" }
  }
}
EOF
tofu init
```

`tofu init` must report `Installed zerorayhq/zeroray v0.1.0 (signed, key ID ...)` with the last 16 characters of
`$FPR`. If it says `unauthenticated` instead, the registry has not linked the key to the provider yet, or the release
was signed with another key.

## 8. Optional: publish to the Terraform registry

1. Sign in at <https://registry.terraform.io> with GitHub and grant the Terraform Registry GitHub app access to the
   `zerorayhq` organization.
2. **User Settings**, **Signing Keys**: choose the namespace `zerorayhq` and paste the content of `"$KEYDIR/zeroray-release-key.asc"`.
3. **Publish**, **Provider**: choose `zerorayhq/terraform-provider-zeroray`. The registry imports the published
   release and adds a webhook for later releases.

Check with Terraform 1.11 or later: the same `main.tf` as above and `terraform init`.

## After the first release

- Update the status line in `README.md` and move the `Unreleased` entries of `CHANGELOG.md` under a heading
  `## <version> (YYYY-MM-DD)` with the date of the tag in UTC (the convention in the header of `CHANGELOG.md`).
- State the supported ZeroRay versions in the release notes and in `README.md`, "Supported ZeroRay versions", as
  "Admin API v1, `info.version` 1.N or later" (ADR-0083 decision 7 of zerorayhq/zeroray, proposed), and keep the sentence in the
  provider description (`internal/provider/provider.go`, rendered into `docs/index.md`) in line with it.

## Provider 1.0 readiness

Provider 1.0 ([zerorayhq/zeroray#265](https://github.com/zerorayhq/zeroray/issues/265)) promises that a configuration
written for 1.0 keeps working with every later 1.x provider and every ZeroRay release that serves Admin API v1,
`info.version` 1.0.0 or later. That promise rests on ZeroRay's own: from release 1.0.0 on, `/api/admin/v1` only grows
and nothing is removed or changes its meaning (ADR-0083 decisions 2, 5 and 7 of zerorayhq/zeroray). Before 1.0.0 an
approved breaking change of the Admin API is still possible, so **provider 1.0 is cut only after ZeroRay 1.0.0 is
released and freezes Admin API v1**, that is, once the compatibility baseline of zerorayhq/zeroray
(`api/compat/baseline/baseline.yaml`) names `v1.0.0`. Until then the provider stays at 0.x.

Checklist, in order:

1. **Release candidate.** While ZeroRay prepares 1.0.0, run the acceptance workflow against its release candidate
   (`gh workflow run acceptance.yml --repo "$REPO" -f zeroray_ref=v1.0.0-rc.<n>`), and fix what fails in the provider
   or, through a `contract-change` issue, in the Admin API before the baseline is set. A breaking change wanted for
   v1 must land before the 1.0.0 baseline (ADR-0083 decision 8).
2. **ZeroRay 1.0.0 freezes Admin API v1.** ADR-0083 is accepted, ZeroRay `v1.0.0` is released, and the baseline
   pull request (`make api-baseline RELEASE=v1.0.0`) is merged, so `api/compat/baseline/baseline.yaml` says
   `release: v1.0.0`.
3. **Vendor the 1.0.0 contract.** `scripts/refresh-admin-api.sh v1.0.0` and `make generate docs test`:
   `api/openapi/SOURCE` names `v1.0.0`, `admin.yaml` has `info.version` 1.0.0 or later, and the acceptance workflow
   installs ZeroRay 1.0.0 from then on.
4. **Coverage.** `TestAdminAPICoverage` (`make test`) is green against the vendored 1.0.0 `admin.yaml`: every
   operation is covered by a resource, ephemeral resource or data source, or excluded with a reason. Run it also
   against `admin.yaml` of zerorayhq/zeroray `main` (workflow `admin-api-coverage.yml`) to see additions that are
   coming.
5. **Deprecations.** Every element of `admin.yaml` marked `deprecated: true` that the provider maps is deprecated in
   the provider too (`DeprecationMessage` on the attribute, resource or data source), naming the replacement
   (ADR-0083 decision 7).
6. **Acceptance against 1.0.0.** The acceptance workflow passes for the release commit with ZeroRay 1.0.0 (the
   release workflow runs it again for the tag).
7. **CHANGELOG.** The `Unreleased` entries move under `## 1.0.0 (YYYY-MM-DD)` (the convention in the header of
   `CHANGELOG.md`), with a line that states the supported versions and the provider's own promise from 1.0 on: no
   attribute, resource or data source is removed or renamed, and no default or meaning changes, within 1.x; a
   breaking change needs provider 2.0.
8. **Supported versions.** `README.md`, "Supported ZeroRay versions", gets the row

   | Provider | ZeroRay | Admin API | OpenTofu | Terraform |
   |---|---|---|---|---|
   | 1.0.x | ZeroRay 1.0.0 or later | v1, `info.version` 1.0.0 or later | 1.11 or later | 1.11 or later |

   and the provider description in `internal/provider/provider.go` (rendered into `docs/index.md` by `make docs`)
   and the release notes say the same.
9. **Tag.** Optionally tag a provider pre-release first (`v1.0.0-rc.1`, published as a pre-release), then `v1.0.0`
   as in the release steps [5](#5-tag-the-release) and [6](#6-check-and-publish-the-draft-release) above. The registries pick it up without a new submission.
