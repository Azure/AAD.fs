## F# Web API endpoint protection using Azure AD roles

[![NuGet](https://img.shields.io/nuget/v/AAD.fs.svg?style=flat)](https://www.nuget.org/packages/AAD.fs/)

#### Consuming the library

The library ships as following packages:

- AAD.fs: F# abstractions with `Async` public interfaces
- AAD.fs.tasks: F# abstractions with `Task` public interfaces
- AAD.Suave: Suave-specific wrappers 
- AAD.Giraffe: Giraffe-specific wrappers 

##### For resource server
- Use Suave or Giraffe package and `PartProtector` abstraction, alternatively build on the base AAD.fs `ResourceOwner` primitives
- Use `Noop.PartProtector` to bypass the verification of demands (for example to implement feature switch)

##### For requesting party
- Use `AsyncRequestor` or `TaskRequestor` from AAD.fs package or [Identity platform SDK](https://learn.microsoft.com/en-us/entra/identity-platform/v2-overview) library directly.

#### Building

From the repository root, run the build, offline tests, documentation, and
packaging without application or publishing credentials:

```sh
dotnet fsi build.fsx -t ci
```

Run `dotnet fsi build.fsx --list` to see the other build targets.

#### Test scenario
The integration suites use [Microsoft Entra application roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps). Register a single-tenant test API with the `api://<application-client-id>` identifier URI, v1 access tokens (`api.requestedAccessTokenVersion` set to `1`), and the application roles in [`AAD.Test/Roles.json`](AAD.Test/Roles.json). Assign the Reader, Writer, and Admin roles to three separate test service principals, one role per principal. Do not create client secrets.

##### Running integration tests

Set `AAD_TEST_TENANT_ID` and `AAD_TEST_APP_ID` to the tenant ID and test API client ID. For each of `READER`, `WRITER`, and `ADMIN`, set `AAD_TEST_<ROLE>_APP_ID` to the corresponding client ID and `AAD_TEST_<ROLE>_ASSERTION_FILE` to an absolute path to a private file containing a fresh OIDC assertion. Run `dotnet fsi build.fsx -t integration`. Offline tests do not need these settings.

For local runs, each test client needs a federated credential that trusts an approved issuer and a distinct workload subject. For example, an approved Kubernetes cluster with a discoverable OIDC issuer can issue a short-lived service-account token for each role via `kubectl create token` with audience `api://AzureADTokenExchange`. Limit token issuance to authorized developers and the three test service accounts. Write the assertions to owner-only files outside the checkout, never to logs, and remove them after testing. `az login` alone does not provide an assertion for these application identities.

For Azure Pipelines, configure three [Azure Resource Manager workload identity federation service connections](https://learn.microsoft.com/en-us/azure/devops/pipelines/release/configure-workload-identity), `AAD-fs-Test-Reader`, `AAD-fs-Test-Writer`, and `AAD-fs-Test-Admin`. Bind each connection's issuer, subject, and audience to its corresponding test app. The connections need a subscription scope but no Azure role assignments. Authorize only the preview pipeline and add a branch-control check allowing only `refs/heads/master` and the pinned 1ES template ref `refs/tags/release` on each connection. Keep these connections separate from the publishing identity; the preview tests request OIDC assertions directly from Azure DevOps and do not log in to Azure Resource Manager. In `AAD-fs-Integration`, keep the exclusive lock and store the tenant ID, four client IDs, and the three service connection IDs under `AAD_TEST_<ROLE>_SERVICE_CONNECTION_ID`. The job requests fresh assertions in memory as needed; do not store them in the variable group.

> Note: 
> Integration tests demonstrate a couple approaches in requestor error handling:
> * Async-based implementation uses custom result type to avoid throwing exceptions
> * Task-based implementation depends on the consumer code to handle the exceptions
>
> Either approach can be used with either version of the requestor.

## Contributing

This project welcomes contributions and suggestions.  Most contributions require you to agree to a
Contributor License Agreement (CLA) declaring that you have the right to, and actually do, grant us
the rights to use your contribution. For details, visit https://cla.opensource.microsoft.com.

When you submit a pull request, a CLA bot will automatically determine whether you need to provide
a CLA and decorate the PR appropriately (e.g., status check, comment). Simply follow the instructions
provided by the bot. You will only need to do this once across all repos using our CLA.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.
