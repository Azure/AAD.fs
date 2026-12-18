#!/usr/bin/env -S dotnet fsi
#load "../AAD.Test/Settings.fs"

open System
open System.IO
open System.Net
open System.Net.Http
open System.Threading
open System.Threading.Tasks
open AADTests.Environment

let values =
    ["AAD_TEST_APP_ID", "11111111-1111-1111-1111-111111111111"
     "AAD_TEST_TENANT_ID", "22222222-2222-2222-2222-222222222222"
     "AAD_TEST_READER_APP_ID", "33333333-3333-3333-3333-333333333333"
     "AAD_TEST_READER_ASSERTION_FILE", "reader.jwt"
     "AAD_TEST_WRITER_APP_ID", "44444444-4444-4444-4444-444444444444"
     "AAD_TEST_WRITER_ASSERTION_FILE", "writer.jwt"
     "AAD_TEST_ADMIN_APP_ID", "55555555-5555-5555-5555-555555555555"
     "AAD_TEST_ADMIN_ASSERTION_FILE", "admin.jwt"]

let oidcEndpoint = "https://dev.azure.com/example/project/_apis/distributedtask/hubs/build/plans/123/jobs/456/oidctoken"
let pipelineValues =
    ["AAD_TEST_ASSERTION_SOURCE", "azure-pipelines"
     "SYSTEM_OIDCREQUESTURI", oidcEndpoint
     "SYSTEM_ACCESSTOKEN", "sensitive-invalid-input-job-token"
     "AAD_TEST_READER_SERVICE_CONNECTION_ID", "66666666-6666-6666-6666-666666666666"
     "AAD_TEST_WRITER_SERVICE_CONNECTION_ID", "77777777-7777-7777-7777-777777777777"
     "AAD_TEST_ADMIN_SERVICE_CONNECTION_ID", "88888888-8888-8888-8888-888888888888"]

let previous =
    ["AAD_TEST_USE_ENVIRONMENT"; "AAD_TEST_READER_SECRET"; "AAD_TEST_WRITER_SECRET"; "AAD_TEST_ADMIN_SECRET"]
    @ (values @ pipelineValues |> List.map fst)
    |> List.map (fun name -> name, Environment.GetEnvironmentVariable name)
let check name condition = if not condition then failwith name else printfn "PASS: %s" name
let reject name read =
    let error = try read (); "" with :? InvalidOperationException as e -> e.Message
    check ("rejects invalid " + name + " without echoing input")
        (error.Contains name && not (error.Contains "sensitive-invalid-input"))

let assertOnDemand (settings: Settings) =
    let tokenMarker = "sensitive-invalid-input"
    let jwt1 = "eyJhbGciOiJSUzI1NiJ9.e30.YQ"
    let jwt2 = "eyJhbGciOiJSUzI1NiJ9.e30.Yg"
    use productionHandler = AssertionSource.createHandler ()
    check "production transport disables redirects and cookies"
        (not productionHandler.AllowAutoRedirect && not productionHandler.UseCookies)
    let requests = ResizeArray<Uri>()
    let mutable respond = fun _ -> Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))
    use handler =
        { new HttpMessageHandler() with
            override _.SendAsync(request, cancellationToken) =
                check "OIDC request uses POST and the job bearer token"
                    (request.Method = HttpMethod.Post && request.Headers.Authorization.Scheme = "Bearer"
                     && request.Headers.Authorization.Parameter = Environment.GetEnvironmentVariable "SYSTEM_ACCESSTOKEN")
                requests.Add request.RequestUri
                respond cancellationToken }
    use httpClient = new HttpClient(handler)
    let read = AssertionSource.readWith httpClient CancellationToken.None
    let jwtResponse (jwt: string) =
        let response = new HttpResponseMessage(HttpStatusCode.OK)
        response.Content <- new StringContent(sprintf """{"oidcToken":"%s"}""" jwt)
        Task.FromResult response
    task {
        respond <- fun _ -> jwtResponse (if requests.Count = 1 then jwt1 else jwt2)
        let! first = read settings.ReaderAssertion
        let! second = read settings.ReaderAssertion
        check "repeated callbacks request fresh assertions" (first = jwt1 && second = jwt2 && requests.Count = 2)
        let! _ = read settings.WriterAssertion
        let! _ = read settings.AdminAssertion
        let expected = ["66666666"; "66666666"; "77777777"; "88888888"]
        for uri, idPrefix in List.zip (List.ofSeq requests) expected do
            check "OIDC URI targets the role's service connection with the official API version"
                (uri.GetLeftPart(UriPartial.Path) = oidcEndpoint &&
                 uri.Query.StartsWith("?api-version=7.1-preview.1&serviceConnectionId=" + idPrefix))

        respond <- fun _ ->
            let response = new HttpResponseMessage(HttpStatusCode.TemporaryRedirect)
            response.Headers.Location <- Uri "https://example.invalid"
            response.Content <- new StringContent(tokenMarker)
            Task.FromResult response
        try
            let! _ = read settings.ReaderAssertion
            failwith "OIDC accepted a redirect."
        with :? InvalidOperationException as error ->
            check "OIDC rejects redirects without leaking response content"
                (requests.Count = 5 && error.Message.Contains("HTTP 307")
                 && not (error.ToString().Contains tokenMarker))

        let assertSanitized label =
            task {
                try
                    let! _ = read settings.ReaderAssertion
                    failwith "Invalid OIDC response was accepted."
                with :? InvalidOperationException as error ->
                    check label (not (error.ToString().Contains tokenMarker))
            }
        respond <- fun _ -> jwtResponse tokenMarker
        do! assertSanitized "malformed JWT is not leaked"
        respond <- fun _ -> Task.FromException<HttpResponseMessage>(HttpRequestException tokenMarker)
        do! assertSanitized "transport diagnostics are not leaked"

        use cancellation = new CancellationTokenSource()
        let started = TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)
        respond <- fun cancellationToken -> task {
            started.SetResult()
            do! Task.Delay(Timeout.Infinite, cancellationToken)
            return new HttpResponseMessage(HttpStatusCode.OK)
        }
        let pending = AssertionSource.readWith httpClient cancellation.Token settings.ReaderAssertion
        do! started.Task
        cancellation.Cancel()
        try
            let! _ = pending.WaitAsync(TimeSpan.FromSeconds 5.)
            failwith "OIDC request ignored cancellation."
        with :? OperationCanceledException ->
            check "cancellation reaches the OIDC HTTP handler" pending.IsCanceled
    }

let directory = Directory.CreateTempSubdirectory("aad-settings-test-").FullName
try
    Environment.SetEnvironmentVariable("AAD_TEST_ASSERTION_SOURCE", null)
    Environment.SetEnvironmentVariable("AAD_TEST_USE_ENVIRONMENT", "false")
    for role in ["READER"; "WRITER"; "ADMIN"] do
        Environment.SetEnvironmentVariable($"AAD_TEST_{role}_SECRET", "legacy-fallback-must-not-be-used")
    for name, value in values do Environment.SetEnvironmentVariable(name, value)
    Environment.SetEnvironmentVariable("AAD_TEST_READER_ASSERTION_FILE", null)
    reject "AAD_TEST_READER_ASSERTION_FILE" (fun () -> Settings.Load() |> ignore)
    Environment.SetEnvironmentVariable("AAD_TEST_READER_ASSERTION_FILE", "reader.jwt")
    let loaded = Settings.Load()
    check "application mapped without opt-in" (loaded.AppId = Guid "11111111-1111-1111-1111-111111111111")
    check "reader id mapped" (loaded.ReaderAppId = Guid "33333333-3333-3333-3333-333333333333")
    check "writer id mapped" (loaded.WriterAppId = Guid "44444444-4444-4444-4444-444444444444")
    check "admin id mapped" (loaded.AdminAppId = Guid "55555555-5555-5555-5555-555555555555")
    check "tenant mapped" (string loaded.TenantId = "22222222-2222-2222-2222-222222222222")
    for name, original in values do
        let invalidValues =
            [null; ""; " "; "$(UNSET)"; "${{ unresolved }}"; "$[unresolved]"]
            @ (if name.EndsWith("_ID") then ["sensitive-invalid-input"; string Guid.Empty] else [])
        for invalid in invalidValues do
            Environment.SetEnvironmentVariable(name, invalid)
            reject name (fun () -> Settings.Load() |> ignore)
        Environment.SetEnvironmentVariable(name, original)

    Environment.SetEnvironmentVariable("AAD_TEST_ADMIN_APP_ID", string loaded.ReaderAppId)
    reject "AAD_TEST_ADMIN_APP_ID" (fun () -> Settings.Load() |> ignore)
    Environment.SetEnvironmentVariable("AAD_TEST_ADMIN_APP_ID", string loaded.AdminAppId)

    let files =
        ["READER", "eyJhbGciOiJSUzI1NiJ9.e30.YQ"
         "WRITER", "eyJhbGciOiJSUzI1NiJ9.e30.Yg"
         "ADMIN", "eyJhbGciOiJSUzI1NiJ9.e30.Yw"]
        |> List.map (fun (role, jwt) ->
            let name = $"AAD_TEST_{role}_ASSERTION_FILE"
            let path = Path.Combine(directory, role + ".jwt")
            Environment.SetEnvironmentVariable(name, path)
            name, path, jwt)
    // Load before the files exist; each callback must read its own current file.
    let settings = Settings.Load()
    for _, path, jwt in files do File.WriteAllText(path, jwt + Environment.NewLine)
    Settings.validateAssertions settings
    let sources = [settings.ReaderAssertion; settings.WriterAssertion; settings.AdminAssertion]
    let currentAssertions = task {
        for (_, _, jwt), source in List.zip files sources do
            let! actual = AssertionSource.readAsync CancellationToken.None source
            check "callback reads the matching assertion without trailing newline" (actual = jwt)
        let _, path, _ = files.Head
        let rotated = "eyJhbGciOiJSUzI1NiJ9.e30.ZA"
        File.WriteAllText(path, rotated)
        let! actual = AssertionSource.readAsync CancellationToken.None settings.ReaderAssertion
        check "callback re-reads a rotated assertion" (actual = rotated)
    }
    currentAssertions.GetAwaiter().GetResult()
    for name, path, jwt in files do
        File.Delete path
        reject name (fun () -> Settings.validateAssertions settings)
        Directory.CreateDirectory path |> ignore
        reject name (fun () -> Settings.validateAssertions settings)
        Directory.Delete path
        for invalid in [" "; "sensitive-invalid-input"; "YWJj.e30.cw"; "eyJhbGciOiJub25lIn0.e30.cw"] do
            File.WriteAllText(path, invalid)
            reject name (fun () -> Settings.validateAssertions settings)
        File.WriteAllText(path, jwt)

    for name, _, _ in files do Environment.SetEnvironmentVariable(name, null)
    for name, value in pipelineValues do Environment.SetEnvironmentVariable(name, value)
    let preflight () = Settings.Load() |> Settings.validateAssertions
    preflight ()
    check "pipeline preflight works without local files or a live OIDC request" true
    for name, original in pipelineValues do
        let invalid = if name = "AAD_TEST_ASSERTION_SOURCE" then "invalid" else "$(unresolved)"
        Environment.SetEnvironmentVariable(name, invalid)
        reject name preflight
        Environment.SetEnvironmentVariable(name, original)
    for endpoint in
        [oidcEndpoint.Replace("https://", "http://")
         oidcEndpoint.Replace("dev.azure.com", "dev.azure.com.example.invalid")
         oidcEndpoint.Replace("dev.azure.com", "dev.azure.com:8443")
         oidcEndpoint.Replace("dev.azure.com", "userinfo@dev.azure.com")
         "https://dev.azure.com/example/project/_apis/build"
         oidcEndpoint + "#sensitive-invalid-input"] do
        Environment.SetEnvironmentVariable("SYSTEM_OIDCREQUESTURI", endpoint)
        reject "SYSTEM_OIDCREQUESTURI" preflight
    Environment.SetEnvironmentVariable("SYSTEM_OIDCREQUESTURI", oidcEndpoint + "?api-version=old&ignored=sensitive-invalid-input")
    let adminKey = "AAD_TEST_ADMIN_SERVICE_CONNECTION_ID"
    Environment.SetEnvironmentVariable(adminKey, Environment.GetEnvironmentVariable "AAD_TEST_READER_SERVICE_CONNECTION_ID")
    reject adminKey preflight
    Environment.SetEnvironmentVariable(adminKey, pipelineValues |> List.find (fst >> (=) adminKey) |> snd)
    let pipelineSettings = Settings.Load()
    check "job token is not stored in settings" (not ((sprintf "%A" pipelineSettings).Contains "sensitive-invalid-input"))
    (assertOnDemand pipelineSettings).GetAwaiter().GetResult()
finally
    for name, value in previous do Environment.SetEnvironmentVariable(name, value)
    Directory.Delete(directory, true)
