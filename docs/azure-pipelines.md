# Azure Pipelines build and release

The repository defines three separate pipelines. `build.fsx` is their shared
entrypoint; the YAML files separate trust and credentials.

| Definition | Host | YAML | Purpose |
|---|---|---|---|
| [`AAD.fs-PR` (15)](https://dev.azure.com/avs-oss/Public/_build?definitionId=15) | `avs-oss/Public` | `.pipelines/azure-pipelines-pr.yml` | 1ES Unofficial: unsigned build, offline tests, docs and packages; no application or publishing credentials |
| [`AAD.fs-Preview` (16)](https://dev.azure.com/avs-oss/Public/_build?definitionId=16) | `avs-oss/Public` | `.pipelines/azure-pipelines-preview.yml` | 1ES Official: build master once, test the artifact against dedicated Entra applications, publish four previews |
| `AAD.fs` | `msazure/One` | `.pipelines/OneBranch.Official.yml` | OneBranch: manually select a successful preview, sign and repack it without rebuilding, then approve publication |

**Before merging the migration:** administrators must complete resource onboarding,
verify PR event delivery and replace the old required check only after the new
one succeeds. YAML alone does not create definitions, grant permissions or
configure approvals. GitHub Actions and tag-based publishing are replaced;
pushing a tag is no longer a release operation.

## Agent prerequisites and dependency feed

Each SDK-consuming job runs `UseDotNet@2` before invoking `build.fsx`, downloading
the Microsoft SDK selected by `global.json` (10.0.403 with latest-patch
roll-forward). This includes PR build, preview build, preview integration,
Windows promotion and the checkout-free release job. Release uses the
downloaded drop's `global.json`, not a source checkout. The SDK supplies the
.NET 10 and ASP.NET Core shared frameworks needed by tests and documentation.

Git must be installed on checkout agents. Azure CLI must be preinstalled for
preview-feed publication and official preview retrieval; `AzureCLI@2` does not
install the CLI. The reference ASB preview explicitly installs `azure-cli` from
the Azure Linux Microsoft repository because its ARM64 image lacks it. This
pipeline has no CLI-install fallback: provision it in the preview image before
enabling publication. Windows promotion also requires PowerShell and the
governed signing tasks. The official image remains digest-pinned; no mutable
container-tag fallback is provided.

Solution and local-tool restore are performed by `ci-restore`; a separate
fsdocs installation is not an image prerequisite. Integration runs staged test
binaries without restoring or rebuilding them. Keep full Git history for its
master-ancestry check.

`NuGet.config` clears inherited package sources and uses only:

```text
https://pkgs.dev.azure.com/avs-oss/Public/_packaging/OSS-FSharp-Consumption/nuget/v3/index.json
```

Solution, local-tool and FSI package resolution use this feed. Saved upstream
packages must be anonymously readable. A feed maintainer must save a new
dependency version from its approved NuGet.org upstream before CI can restore
it. Never grant untrusted builds upstream-saving or feed-publishing rights,
authenticate fork restores, or add a direct NuGet.org fallback.

FSI resolves `build.fsx`'s `#r` dependencies before `ci-restore` can run.
Mirror their exact versions, including `MSBuild.StructuredLogger` 2.2.291.
A warm local package cache can hide missing feed entries.

Check empty-cache solution, tool and FSI restores during onboarding. A feed
without vulnerability advisory metadata does not establish a clean dependency
audit. The reference project's setup guide also warns of public-project access
changes in 2027; confirm the anonymous consumption path with feed owners before
that transition.

## PR and preview onboarding

The two `avs-oss/Public` definitions use GitHub `Azure/AAD.fs` and the existing
`Public` GitHub App connection. Once the pipeline YAML is merged, set both
definitions' default branch to `refs/heads/master`. For reprovisioning, use the
names and YAML paths above and verify the App can access this repository.
If an App connection is unavailable, a repository administrator must configure
an AAD.fs-specific OAuth connection and verify its `push`, `pull_request` and
`issue_comment` webhooks.
An OAuth connection stops working if the authorizing account loses access.
Check actual PR/fork events rather than relying on manual queues.

Set these nonsecret definition variables; disable queue-time overrides:

| Definition | Variables |
|---|---|
| PR | `PR_POOL_NAME`, `PR_POOL_IMAGE`, `PR_SOURCE_ANALYSIS_POOL_NAME`, `PR_SOURCE_ANALYSIS_POOL_IMAGE` |
| Preview | `PREVIEW_POOL_NAME`, `PREVIEW_POOL_IMAGE`, `PREVIEW_SOURCE_ANALYSIS_POOL_NAME`, `PREVIEW_SOURCE_ANALYSIS_POOL_IMAGE` |

Use authorized, isolated Azure Linux ARM64 build agents and Windows source
analysis agents. The ASB reference uses the `avs-management-1es-arm64-pool-westus2`
pool with `avs-management-azure-linux-3-arm64-1es-image-westus2`, and
`avs-management-1es-hosted-pool` with
`avs-management-windows-2025-1es-image` for analysis. Those are precedents,
not evidence that the remaining image prerequisites are installed. Authorize
both pools for each AAD.fs definition individually; do not enable access for
all pipelines.
Retain required 1ES output scanning and SBOM checks; resolve scanner/image
compatibility with the template owners.

Keep fork secrets and equal fork permissions disabled, require maintainer
approval for fork validation, and restrict job-token scope and repository
access. Do not authorize the PR definition for any protected variable group,
Azure connection, signer, feed writer or release environment. The project build
identity must not be a preview-feed writer.

### Integration resources

Provision an AAD.fs-specific resource application, Reader/Writer/Admin client
applications and their role assignments outside the pipeline. `registerSample`
is a developer provisioning target, not a CI dependency. Do not copy the ASB
Service Bus namespace or its credential-selection settings.

Create the protected variable group `AAD-fs-Integration` with:

```text
AAD_TEST_APP_ID
AAD_TEST_TENANT_ID
AAD_TEST_READER_APP_ID
AAD_TEST_READER_SECRET
AAD_TEST_WRITER_APP_ID
AAD_TEST_WRITER_SECRET
AAD_TEST_ADMIN_APP_ID
AAD_TEST_ADMIN_SECRET
```

Mark client secrets secret. Authorize only `AAD.fs-Preview`, enforce trusted
master branch checks, and configure an exclusive-lock check on the group:
the integration stage's `lockBehavior: sequential` uses that check to serialize
the shared test resources. Limit who can edit/queue the definition and change
the group or its checks. Contributor-editable YAML conditions are not access
controls.

Only the integration step maps these values and sets
`AAD_TEST_USE_ENVIRONMENT=true`; local tests continue using user secrets.
The staged binaries, not a second compilation, run both integration suites.
Missing settings or failed, missing, zero or skipped results prevent preview
publication. Never include credentials or access tokens in the drop.

### Preview publication and versions

Create the workload-identity-federated Azure connection `AAD-fs-Preview-Feed`
for a scoped identity allowed to push to `avs-oss/Public/OSS-FSharp-Preview`.
Authorize only the preview definition and enforce master branch checks outside
the YAML. It is not the shared project build identity. `AzureCLI@2` supplies an
isolated login; the build target obtains a short-lived Azure DevOps token and
removes temporary push credentials afterward.

Master pushes are batched; manual preview runs must also select master.
The four packages are `AAD.fs`, `AAD.fs.tasks`, `AAD.Suave` and `AAD.Giraffe`.
Their assemblies use `X.Y.N`; previews use `X.Y.N-preview`, including references
between these packages. `X.Y` comes from `RELEASE_NOTES.md`, and
`N = Build.BuildId + PACKAGE_PATCH_OFFSET` must fit the assembly patch range.
Before first publication, check every package's version history and choose a
nonnegative offset that avoids collisions. Change the offset in reviewed YAML,
not at queue time.

## Official promotion onboarding

Onboard `AAD.fs` in `msazure/One` through the supported OneBranch process.
Set the administrator-owned `OFFICIAL_WINDOWS_IMAGE` to an approved image
repository (without a tag or digest) and `OFFICIAL_WINDOWS_IMAGE_SHA256` to its
64-character digest. The YAML constructs a digest-pinned reference and provides
no mutable tag default. Confirm Git, PowerShell, Azure CLI and signing support
where used before enabling the definition; each job installs its pinned SDK.

Create these AAD.fs-specific resources:

- `AAD-fs-Preview-Read`: federated Azure connection whose identity can read the
  preview definition, completed runs and their `drop` artifacts in
  `avs-oss/Public`; no feed-write or application-provisioning rights.
- `AAD-fs-NuGetOrg`: external NuGet connection to
  `https://api.nuget.org/v3/index.json`, scoped to pushing new versions of the
  four AAD.fs packages. Confirm all four package owners authorize this release
  identity. The reference uses expiring scoped NuGet keys; GitHub's OIDC
  trusted-publisher policy is not an ADO publishing credential.
- `AAD-fs-Release`: environment with required human approval, requester
  self-approval disabled, an appropriate timeout and restricted administrators.

Authorize these resources only for the official definition, enforce protected
master branch controls, restrict queue/edit permissions and disable queue-time
variable overrides. Enable the required OneBranch signing profiles:
`external_distribution` for first-party DLLs and `CP-401405` for nupkgs.
Register the intended signing certificate with the NuGet package owner before
the first signed push.

The release stage is a OneBranch deployment job:
`ob_release_usedeploymentjob: true` and
`ob_deploymentjob_environment: AAD-fs-Release` are essential.
`ob_release_environment: Production` alone does not impose approval.

## Release procedure

1. Merge reviewed code to master and wait for `AAD.fs-Preview` to build,
   integration-test and publish the complete preview set.
2. Queue `AAD.fs` manually on master, setting `previewRunId` to that successful
   preview run. The default `0` is intentionally invalid.
3. Inspect the selected run, commit, version, package set, signing subjects,
   provenance and final hashes. Promotion fetches the run's artifact rather
   than packages from the feed. It signs both target frameworks, removes the
   preview suffix and updates only the corresponding internal dependency
   versions and package metadata. It never recompiles or reruns integration.
4. Reject the release approval for a signing dry run, or approve publication.
   The checkout-free release job revalidates the signed artifact before the
   native NuGet task receives the publishing credential.

There is no second publish flag. PRs, non-master runs, failed integration and
unapproved promotions cannot publish official packages. NuGet publication is
not transactional across four packages: inspect existing versions and hashes
after a partial failure before arranging a controlled retry. Duplicate-version
errors are not silently ignored.

## Local checks and cutover

With the required SDK and feed dependencies available:

```text
dotnet tool restore
./build.fsx -t check
./build.fsx --list
./build.fsx -t graph ci preview preview-integration preview-publish promote-fetch promote-pack promote-stage publish
./build.fsx -t ci
```

Local CI uses `nugets/pipeline-drop`, external temporary contract-check storage,
and the existing local version (`BUILD_NUMBER`, or `0.0.0` without it).
Pipelines must supply `CHECK_DIRECTORY`, `ARTIFACT_DIRECTORY`, `BUILD_BUILDID`
and `PACKAGE_PATCH_OFFSET` explicitly; missing configuration fails closed.
To keep local results elsewhere, set `ARTIFACT_DIRECTORY` to an isolated output
directory and `CHECK_DIRECTORY` to an external temporary directory. On Windows,
use `dotnet fsi build.fsx` instead of `./build.fsx`. Local `test` remains the
default; `integration` requires the developer's existing user-secret settings.

The pinned `fsdocs-tool` 22.2.0 reads the SDK's compressed F# signature metadata.
Documentation generation uses Release binaries and checks the sample and API
pages strictly; the older formatting command tool cannot read these assemblies.

Before cutover, expand all three YAML entrypoints through ADO, including the
promotion view with no parameter supplied. Verify actual same-repo/fork PR
runs, master previews, authenticated integration, preview publication, genuine
Windows signatures, rejected approvals and an approved release separately.
Offline contract checks cannot establish any of those external permissions or
execution results.

Replace GitHub's required status only after ADO reports success. Remove the
obsolete Actions language from GitHub's default CodeQL setup when no workflows
remain; otherwise its analysis fails because it finds no Actions source.
Changing default code-scanning setup requires repository security permissions.
Retain Dependabot.
Retire only unused AAD.fs-specific GitHub environment/secrets and NuGet
trusted-publisher access after the new release path is verified. Do not delete
shared connections or identities.

Before any package release, rollback can restore the previous GitHub workflow
and disable the ADO definitions. After certificate-policy or credential changes,
revalidate the old publication path first; unsigned packages may no longer be
accepted. Never enable both release paths for the same package version.
