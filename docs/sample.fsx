(*** hide ***)
#I "../.fsdocs/references"
#r "Microsoft.AspNetCore.Http.Abstractions"
#r "Microsoft.AspNetCore.Http.Features"
#r "Microsoft.AspNetCore.Http"
#r "AAD.Giraffe.dll"
#r "AAD.fs.tasks.dll"
#r "Giraffe.dll"
#r "System.IdentityModel.Tokens.Jwt.dll"
open System
open System.Threading.Tasks
open Giraffe
open AAD

(** The sample
---------
The example implements authorization using [Microsoft Entra application roles](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps). The resource server validates tokens issued for a test API. Three separate service principals act as clients: one Reader, one Writer, and one Admin.

The test API defines these application role values:

- `Admin` with `*/*` value
- `Reader` with `items/r` value
- `Writer` with `items/w` value

This page builds without credentials or a live tenant. To run the scenario against Entra, follow the repository's [integration test setup](https://github.com/Azure/AAD.fs#running-integration-tests) to configure workload identity federation for the three clients.

After you register the API, you can find its roles in the application's manifest:

![appRoles](content/manifest_roles.png)


You can check the client role assignments under **Users and groups** on the API's enterprise application:

![assignments](content/assignments.png)


Authoring the roles
---------
The role values can be anything you need. The example here demonstrates the capability of the library to deal with patterns and wildcards:

A "pattern" means that we can expect a structure in the value, like "items/r" or "items.r" - `/` is the default separator, but the character is configurable - use `PartProtector.mkNew` instead of `mkDefault` if you need to change it. </br>
Use `*` wildcard in any segment of the role value to make any demand match that part of the pattern, for example `items/*` in the role value will match the demands like `items/r`, `items/w`, etc. </br>
`*/*` means that the identity with that claim in the token will have access to APIs that demand `items`, `fiddles/play`, `cats/herd`, etc with or w/o any 2nd (verb) segment.

Complex demands can be expressed by combining the patterns with `Any` and `All`, for example:

- `All [Pattern ["A";"1"]; Pattern ["B";"2"]]` will only match if both `A/1` and `B/2` are present among the token claims. 
*)


(** Implementing Resource Server
---------
The full source code for this sample is in `AAD.tasks.Test/ResourceServers.fs`, but here are the important ingredients:
*)

let resourceServer httpClient (audience: Audience list) authority =
    task {
        let! protector =
            PartProtector.mkDefault httpClient audience authority

        let read : HttpHandler =
            protector.Verify (fun ctx -> Task.FromResult <| Pattern ["items"; "r"])
                             (fun token -> text "Read!")

        let write : HttpHandler =
            protector.Verify (fun ctx -> Task.FromResult <| Pattern ["items"; "w"])
                             (fun token -> text "Written!")

        return
            choose [
              HEAD >=> route "/" >=> Successful.NO_CONTENT
              GET >=> route "/" >=> read
              PUT >=> route "/" >=> write
              RequestErrors.NOT_FOUND ""
            ]
    }

(** 
As you can see:

- `protector` accepts only tokens issued for the configured API audience.
- the functions that return the demands for a given handler are asynchronous to facilitate potential IO based on the context of the request.
- `read` HttpHandler demands access with a token that has a claim in one of [`role`, `roles` or `scp`] that matches the pattern `items/r` 
- `write` HttpHandler demands access with a token that has a claim that matches the pattern `items/w`

And as mentioned above, `Admin` with its `*/*` value will meet both of those demands.
*)


(** Requesting the token
---------
The client requests an access token for the API using the scope `api://<api-client-id>/.default`. The `/.default` suffix requests the application permissions already granted to the calling service principal; the API checks those roles in the access token.

The integration suites use [MSAL](https://github.com/AzureAD/microsoft-authentication-library-for-dotnet) with `WithClientAssertion` and `AcquireTokenForClient`. The callback reads a short-lived OIDC assertion for the client from a private file. Entra exchanges that assertion for the API access token. The resource-server example above takes the authority and audience as parameters and does not acquire a client credential.
*)


(** Passing the token with a call
---------
Considering that the token is refreshed periodically, `AsyncRequestor` or `TaskRequestor` can be useful to ensure a token is obtained and associated it with each request.   
*)
