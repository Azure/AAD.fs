# Plan: migrate build and release to Azure Pipelines

Status: proposed implementation plan; no pipeline cutover or resource
authorization is performed by this document.

## Goal and reference

Move AAD.fs from GitHub Actions to the three-pipeline model in
[Azure/DatatypeChannels.ASB](https://github.com/Azure/DatatypeChannels.ASB).
Keep `build.fsx` as the build entrypoint, isolate contributor builds from
credentials, and promote tested previews to signed nuget.org releases without
rebuilding them.

The reference is its fetched `origin/master` at
[`036135e`](https://github.com/Azure/DatatypeChannels.ASB/tree/036135e44d5c965ee50d7c41b36d65e65c6b2aa8),
not the older local checkout. Relevant changes:

- [Azure/DatatypeChannels.ASB#32](https://github.com/Azure/DatatypeChannels.ASB/pull/32)
  introduced 1ES PR validation, trusted previews, OneBranch promotion, the
  consumption feed, and offline pipeline contract checks.
- [Azure/DatatypeChannels.ASB#34](https://github.com/Azure/DatatypeChannels.ASB/pull/34)
  selected the dedicated `OSS-FSharp-Preview` feed. Its accompanying commits
  document OAuth/webhook-based triggering where the GitHub App is not mapped
  to the ADO organization.
- [Azure/DatatypeChannels.ASB#35](https://github.com/Azure/DatatypeChannels.ASB/pull/35)
  restricted integration authentication to the intended Azure CLI identity.
- [Azure/DatatypeChannels.ASB#36](https://github.com/Azure/DatatypeChannels.ASB/pull/36)
  removed blocking asynchronous setup during test-module initialization.
- [Azure/DatatypeChannels.ASB#37](https://github.com/Azure/DatatypeChannels.ASB/pull/37)
  defaulted `previewRunId` to `0`, rejected that value before network access,
  and made release approval the single publication gate.

The source README reports a completed preview run but no completed promotion.
Its setup guide retains older, contradictory preview-validation notes.
Treat the YAML and scripts as implementation precedent, not proof that signing,
publication, or any AAD.fs resource is ready. This plan has not queried or
changed live ADO configuration.

## Current AAD.fs contract

Baseline: [`9312e16`](https://github.com/Azure/AAD.fs/tree/9312e167c71caa074ff9d2998a36b0df711a3d94).

| Area | Behavior to preserve or deliberately replace |
|---|---|
| Packages | Publish `AAD.fs`, `AAD.fs.tasks`, `AAD.Suave`, and `AAD.Giraffe` together. Preserve `net8.0;net10.0`, public APIs, package identities, and project-reference relationships. |
| PR CI | `.github/workflows/azure.aad.fs.yml` runs `build.fsx -t ci` without publishing credentials. The FAKE closure builds, runs non-integration/non-interactive tests, generates docs, and packages. Preserve that coverage. |
| Release | Tag pushes currently rebuild and publish through NuGet/login and GitHub OIDC. Replace this intentionally with manual promotion of a successful master preview and an external ADO approval. Tags will no longer release. |
| Version | `RELEASE_NOTES.md` supplies major/minor (`7.0` currently); `BUILD_NUMBER` supplies the patch, or local builds use `0.0.0`. Preserve local version behavior; use a separate explicit ADO version path. |
| Integration | Both test projects use `AAD.Test/Settings.fs`, currently loaded from user secrets. `registerSample` creates Entra applications, principals, and role assignments. None of that provisioning belongs in CI. |
| Local targets | Keep default `test`, developer `registerSample`/`unregisterSample`, integration filtering, docs, and local packaging available. Do not silently attach provisioning or publication to them. |

`common.props` already enables `ContinuousIntegrationBuild` when `TF_BUILD` is
true. There is no committed `global.json` or `NuGet.config`; the current action
requests SDK `10.0.300`, whereas the README still says SDK 8 is sufficient.
The existing graph generates `Directory.Build.props` after build/test; the new
pipeline graph must generate version metadata before restore/build so packaged
assemblies and package metadata agree.

## Proposed architecture

Replicate the latest three-way separation, not the reference's intermediate
two-pipeline design. A PR-only migration would leave releases on GitHub;
a single privileged build/release definition would weaken the trust boundary.
Neither is the intended end state.

| Definition (proposed name) | Host/template | Trigger and output | Privileges |
|---|---|---|---|
| `AAD.fs-PR` | `avs-oss/Public`, 1ES Unofficial | PRs targeting master; unsigned candidate drop, offline tests and docs | No application, Azure, signing, preview-write, or release credentials |
| `AAD.fs-Preview` | `avs-oss/Public`, 1ES Official | Batched master pushes or manual master run; four `X.Y.N-preview` packages and test evidence | Dedicated integration settings and preview-feed push, scoped only to this definition |
| `AAD.fs` | `msazure/One`, OneBranch Official CrossPlat, `NonAzure` | Manual master run selecting `previewRunId`; signed `X.Y.N` package set | Read the approved preview definition, sign first-party outputs, publish only after approval |

Use the reference's Azure Linux ARM64 build/Windows source-analysis split only
after the pool owners authorize isolated AAD.fs use and the images pass the
SDK/runtime and tool checks. Confirm the Windows OneBranch signing image
separately. Do not copy ASB definition IDs, Service Bus resources, approver lists,
or package-specific NuGet connections.

YAML conditions and script guards provide defense in depth, not authorization:
contributors can edit both. Administrators must restrict connection use,
definition editing/queuing, job tokens, fork permissions, and release approvals
outside repository-controlled YAML. Never grant preview-feed write access to
the shared project build identity.

### AAD.fs-specific integration and package handling

The ASB namespace, `SERVICE_BUS_NAMESPACE`, and `AZURE_TOKEN_CREDENTIALS` cannot
configure these MSAL client-secret tests. Provision a dedicated test resource
application and Reader/Writer/Admin clients outside CI. The preview definition
alone receives the settings required by `Settings`: `AppId`, `TenantId`, and
the three client IDs/secrets.

Proposed minimal adapter: retain user secrets for local tests, and explicitly
enable an environment configuration provider for trusted integration execution
with prefix `AAD_TEST_`. Map those eight settings from an AAD.fs-only protected
variable group; never emit them in logs, test attachments, or the drop.
Validate required settings before starting live tests. Keep offline discovery
and test execution independent of those settings. Review masking of existing
HTTP logging before enabling this path. Redesigning clients for federated
authentication is a separate alternative, not an assumed capability.

Compile and pack once in preview. Stage the two test projects' compiled output,
runtime dependencies and fixture files, alongside the exact four packages.
Run integration from that drop, without restore/build/pack or application
provisioning. Verify that tested first-party DLLs match packaged DLLs for the
tested framework; require both suites to execute a nonzero expected test set,
with no failed or skipped integration tests, before publishing any preview.
Bound suite execution and server-start waits; do not copy the ASB initialization
or credential workaround into unrelated AAD.fs code.

Promotion must process an exact allowlist of four package IDs and both target
frameworks, not an ASB-style single DLL/package. Sign every first-party library
DLL, preserve strong-name identity where present, and verify the intended
Microsoft Authenticode signer and timestamp. Never re-sign third-party code.
Repack without compilation, strip `-preview`, and rewrite only intra-set nuspec
dependency versions that refer to these four preview packages. Update the
package's own version in its nuspec and `.psmdcp` core properties consistently.
Preserve external dependency versions, dependency groups, PDBs, XML docs, and all
other payloads.
Sign each nupkg, verify signatures and allowed byte changes, and seal the entire
set with package hashes and provenance. Reject missing, extra, duplicate, or
mixed-version packages.

## File map for implementation

| File | Action and purpose |
|---|---|
| `.pipelines/azure-pipelines-pr.yml` | Create: 1ES Unofficial entrypoint, no privileged resources |
| `.pipelines/build.yml` | Create: shared credential-free build/test/docs/package stage |
| `.pipelines/azure-pipelines-preview.yml` | Create: 1ES Official build, artifact integration, preview publication |
| `.pipelines/OneBranch.Official.yml` | Create: fetch, sign, repack, seal, approval-gated native NuGet push |
| `global.json` | Create: explicit SDK/roll-forward policy; proposed reference baseline `10.0.403` / `latestPatch`, subject to image and dependency validation |
| `NuGet.config` | Create: sole approved consumption source, no credentials or public-source fallback |
| `build.fsx` | Modify: separate FAKE graphs, versioning, trust checks, exact package-set validation and artifact handoffs; factor cohesive helpers if needed after surveying local precedent |
| `tests/Pipeline.Tests.fsx` | Create: offline characterization and regression checks against the actual entrypoint |
| `AAD.Test/Settings.fs` | Modify: explicit trusted-CI settings adapter, preserving local user-secrets behavior |
| `AAD.Test/AAD.Test.fsproj` | Modify only if needed for the environment configuration provider |
| `AAD.Test/TestsCommon.fs`, `AAD.tasks.Test/TestsCommon.fs` | Modify only where artifact execution, bounded startup or safe discovery requires it; preserve test semantics |
| `README.md`, `docs/azure-pipelines.md` | Update/create: actual build prerequisites, commands, setup, release, and cutover guide |
| `.github/workflows/azure.aad.fs.yml` | Remove only after successful replacement validation and administrator cutover |

Retain `.github/dependabot.yml`. Do not change library APIs or target frameworks
as part of this migration.

## Implementation sequence and acceptance

Each phase is a reviewable commit. F# edits should follow local representation
precedent and pass F# validation, including consistency with neighboring code.
Do not treat later administrator tasks as already authorized or completed.

### 1. Characterize and separate build graphs

Before refactoring, characterize the baseline's local version fallback,
package set/TFMs, test category filters, docs generation, and target closures.
These checks should pass against the baseline. Add separate failing regression
checks for the intended ADO behavior, then implement it in `build.fsx`.

Expose `ci`, `preview`, `check-trust`, `preview-integration`,
`preview-publish`, `promote-fetch`, `promote-pack`, `promote-stage`, and
`publish`; retain `release` as the gated publication alias. `publish` validates
the signed artifact; the native ADO NuGet push task owns credentials.
Do not retain a bypass to the old build-and-push release graph.

Add credential-free `check` and `graph` introspection. Help/list/graph must not
load secrets, authenticate, provision, or execute target bodies. For `ci`,
generate metadata, restore, build, run offline tests, generate docs, pack without
rebuilding, and stage. Verify forbidden dependencies on every privileged graph,
including invocation through FAKE `--single-target`.

Acceptance: local default behavior remains characterized; `ci` produces all
four packages and docs with no application credentials. Missing settings do not
break offline test discovery. Privileged denial tests fail before network calls.

### 2. Establish reproducible inputs and PR validation

Pin FSI package references as well as the SDK and existing tool manifest.
Use `OSS-FSharp-Consumption` as the sole proposed restore source, after its
owners save the full AAD.fs dependency closure. Prove solution restore, tool
restore, and FSI resolution from empty caches with credentials/plugins disabled.
CI must not gain upstream-saving rights.

Require SDKs, runtimes and tools preinstalled as the safe default. The reference
uses `UseDotNet@2` and a runtime Azure CLI installation under its owner's approval;
that approval does not transfer here. If preinstallation is unavailable, obtain
explicit approval for exact downloads/feeds and pinning before generating those
steps. AAD.fs may not need Azure CLI at all if preview publication uses an
approved native task/connection.

Create the PR YAML and shared stage. Verify actual same-repo and fork events,
not just manual queueing. If the GitHub App cannot reach `avs-oss`, have a
repository administrator authorize an AAD.fs OAuth connection and verify its
webhooks; do not assume the ASB connection works for this repository.
Declare outputs through governed `templateContext` artifacts, preserve required
SDL/SBOM scanning, and validate inventory against the package set. Resolve image
scanner limitations with the template owners rather than silently disabling
required checks.

Acceptance: offline contracts pass; one same-repo PR and one authorized fork PR
run on the intended isolated pool with no privileged resources; docs, all four
packages and test results are present. Configure fork approval, restricted job
tokens, and disabled fork secrets before accepting untrusted builds.

### 3. Build, test and publish trusted previews

Implement the settings adapter and artifact-driven integration described above.
Create the preview graph and master-only YAML, with full Git history for an
ancestry check before credentials are exposed. Require repository
`Azure/AAD.fs`, branch `refs/heads/master`, and a CI/manual reason; enforce these
conditions in target bodies too. Serialize use of shared test resources using
an administrator-configured protected resource lock, not batching alone.

Calculate `N = Build.BuildId + PACKAGE_PATCH_OFFSET` from the preview run.
Validate a numeric release-notes major/minor, a nonnegative offset and
`0 <= N <= 65534`; reject missing, malformed, or overflowed values.
Check the version history of all four packages before setting the offset.
Assemblies use `X.Y.N`; package and intra-set dependency versions use
`X.Y.N-preview`. Never use the later promotion run ID as a version.

Publish all four packages to `OSS-FSharp-Preview` only after both integration
suites pass against the staged binaries. Use a short-lived/scoped credential,
available only to the trusted publication step. Save package hashes, commit,
run/definition identity, versions and test results in the drop; no secrets.

Acceptance: a real master preview passes both suites and all four previews are
consumable together. Failed/missing/zero/skipped test results, modified drops,
untrusted refs and absent settings cannot publish. Do not proceed to releases
on the strength of mocked integration or static YAML checks.

### 4. Promote the exact preview through OneBranch

Require a manual master run and `previewRunId` defaulting to `0`. Reject `0`,
negative and malformed IDs before any network access. Fetch only a completed,
successful run from the administrator-confirmed AAD.fs preview definition,
repository, master branch and allowed reason. Never consume a PR drop or
re-download packages from the mutable preview feed as promotion input.

Verify provenance, hashes, package inventory and test evidence before signing.
Keep signing scratch outside the published drop. Exercise the multi-package
transformation above and reject unexpected payload or external-dependency
changes. The signed artifact carries the build entrypoint, pinned SDK/feed
configuration, release notes, promotion manifest and final hashes so the
release job needs no source checkout.

Release uses a OneBranch deployment job with `ob_release_usedeploymentjob: true`
and an AAD.fs-specific environment approval. `ob_release_environment: Production`
alone is insufficient. Validate every package and signature again before the
first native push. Restrict its NuGet connection to this official definition.
There is no second publish boolean: rejecting approval is the dry run.

Acceptance: Windows signature checks and a real promotion of a tested preview
pass; rejecting approval leaves signed artifacts and publishes nothing.
Approval publishes exactly the validated package set. A partial push is reported
as partial; NuGet has no four-package transaction. Inspect existing versions
and hashes before a controlled retry; never hide collisions with skip-duplicate.

### 5. Cut over and retire GitHub release access

Keep the current workflow and required check until ADO validation is green.
Before removing them, have administrators confirm protected master reviews,
per-definition resource authorization, approver separation, no queue-time
security/version overrides, and working PR delivery. Replace the required check
only after the new status appears successfully.

Create an AAD.fs-scoped external NuGet connection and verify ownership of all
four IDs, key scope/expiry, signing-certificate registration and approvers.
The reference documents short-lived scoped API keys for ADO; do not assume the
existing GitHub NuGet trusted-publisher policy can be reused by ADO.

After an approved real release and validation of package consumption, remove
the GitHub workflow, replace its README badge, and retire only AAD.fs-specific
GitHub environment/secrets and NuGet trusted-publisher access that are no longer
used. Review CodeQL's Actions-language configuration after deleting workflows.
Keep Dependabot and unrelated shared resources intact.

Rollback before release: disable the new definitions and keep the old workflow.
After signing-certificate policy or release-access changes, revalidate the old
publishing path before considering rollback; an unsigned GitHub package may no
longer be accepted. Never run both release paths for the same version.

## Verification commands and release gates

After implementation, the proposed entrypoints are:

```text
dotnet fsi build.fsx -t check
dotnet fsi build.fsx -- --help
dotnet fsi build.fsx --list
dotnet fsi build.fsx -t graph ci preview preview-integration preview-publish promote-fetch promote-pack promote-stage publish
dotnet tool restore
dotnet fsi build.fsx -t ci
git diff --check
```

Set `CHECK_DIRECTORY` to an external session/temp directory and
`ARTIFACT_DIRECTORY` to an isolated output directory. Contract checks must
exercise the actual entrypoint, artifact-hosted entrypoint and denial paths,
not a duplicate model of the implementation. Cover preview/release version
relationships, exact package inventory and dependency rewrites, tampering,
unauthorized refs/reasons, single-target bypasses, and test-result failure modes.
Run Windows Authenticode/NuGet verification for real signing claims.

Use ADO YAML preview/expansion for all three entrypoints, including the
no-parameter promotion view; this is not a substitute for live runs. Record
separately: offline checks, Linux/ARM64 PR runs, authenticated integration,
preview-feed publication, signing dry run, approval rejection and actual
nuget.org release.

Remaining owner confirmations before implementation/cutover:

- AAD.fs definitions, pool/image permissions, GitHub event connection and status
  name, and OneBranch onboarding.
- Approved tool/SDK provisioning; anonymous access to the full consumption
  dependency closure and a viable feed path before the reference's documented
  2027 public-project access change.
- Dedicated integration tenant/resources, protected settings, role assignments,
  result expectations and locking.
- Preview-feed publication identity, preview definition identity, release
  environment/approvers, signing profiles/certificate and four-package NuGet
  ownership/key scope.

These are explicit readiness gates, not claims that resources exist. This plan
does not authorize package publication, runtime downloads, credential changes,
or application provisioning.
