[<AutoOpen>]
module AADTests.Environment

open System
open System.IO
open System.Net.Http
open System.Net.Http.Headers
open System.Text.Json
open System.Text.RegularExpressions
open System.Threading
open System.Threading.Tasks

let private required name =
    let value = Environment.GetEnvironmentVariable name
    if String.IsNullOrWhiteSpace value || value.Contains("$(")
       || value.Contains("${{") || value.Contains("$[") then
        invalidOp (sprintf "Configure %s for federated integration tests." name)
    value

let internal requiredId (read: string -> string) name =
    match Guid.TryParse(read name) with
    | true, id when id <> Guid.Empty -> id
    | _ -> invalidOp (sprintf "%s must be a nonempty GUID." name)

let private id name = requiredId required name

let private requireDistinct message ids =
    if Set.count (set ids) <> 3 then invalidOp message

/// Location of a federated assertion, without retaining any token.
type AssertionSource =
    private
    | AssertionFile of variable: string * path: string
    | AzurePipelines of endpoint: Uri * serviceConnectionId: Guid

[<RequireQualifiedAccess>]
module AssertionSource =
    let private compactJwt = Regex(@"\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z")
    let private oidcPath =
        Regex(@"\A/[^/]+/[^/]+/_apis/distributedtask/hubs/[^/]+/plans/[^/]+/jobs/[^/]+/oidctoken\z",
              RegexOptions.IgnoreCase ||| RegexOptions.CultureInvariant)
    let private bearerToken = Regex(@"\A[A-Za-z0-9._~+/-]+=*\z")
    let internal createHandler () = new HttpClientHandler(AllowAutoRedirect = false, UseCookies = false)
    let private client = lazy (new HttpClient(createHandler ()))

    let private file variable = AssertionFile(variable, required variable)

    let private unreadable variable =
        InvalidOperationException(sprintf "%s must point to a readable assertion file." variable)

    let internal isBearerToken (value: string) =
        not (isNull value) && bearerToken.IsMatch value

    let private jobToken () =
        let value = required "SYSTEM_ACCESSTOKEN"
        if not (isBearerToken value) then invalidOp "SYSTEM_ACCESSTOKEN is not a valid bearer token."
        value

    let private azurePipelines () =
        let endpoint =
            match Uri.TryCreate(required "SYSTEM_OIDCREQUESTURI", UriKind.Absolute) with
            | true, uri when uri.Scheme = Uri.UriSchemeHttps && uri.IdnHost = "dev.azure.com"
                             && uri.IsDefaultPort && uri.UserInfo = "" && uri.Fragment = ""
                             && oidcPath.IsMatch uri.AbsolutePath -> Uri(uri.GetLeftPart UriPartial.Path)
            | _ -> invalidOp "SYSTEM_OIDCREQUESTURI must be an HTTPS dev.azure.com job OIDC endpoint."
        // Check the job token exists, but do not retain it in a settings record or cache key.
        jobToken () |> ignore
        fun connectionId -> AzurePipelines(endpoint, connectionId)

    let internal loadAzurePipelines read variable =
        let connectionId = requiredId read variable
        azurePipelines () connectionId

    let internal loadRoles () =
        match Environment.GetEnvironmentVariable "AAD_TEST_ASSERTION_SOURCE" with
        | null | "file" ->
            file "AAD_TEST_READER_ASSERTION_FILE",
            file "AAD_TEST_WRITER_ASSERTION_FILE",
            file "AAD_TEST_ADMIN_ASSERTION_FILE"
        | "azure-pipelines" ->
            let reader = id "AAD_TEST_READER_SERVICE_CONNECTION_ID"
            let writer = id "AAD_TEST_WRITER_SERVICE_CONNECTION_ID"
            let admin = id "AAD_TEST_ADMIN_SERVICE_CONNECTION_ID"
            [reader; writer; admin]
            |> requireDistinct
                "AAD_TEST_READER_SERVICE_CONNECTION_ID, AAD_TEST_WRITER_SERVICE_CONNECTION_ID, and AAD_TEST_ADMIN_SERVICE_CONNECTION_ID must be distinct."
            let source = azurePipelines ()
            source reader, source writer, source admin
        | _ -> invalidOp "AAD_TEST_ASSERTION_SOURCE must be 'file' or 'azure-pipelines'."

    let private decode (value: string) =
        let padded = value.PadRight((value.Length + 3) / 4 * 4, '=')
        Convert.FromBase64String(padded.Replace('-', '+').Replace('_', '/'))

    let private isSignedJwt (value: string) =
        try
            match value.Split('.') with
            | [| header; payload; signature |] when compactJwt.IsMatch value ->
                use headerJson = JsonDocument.Parse(ReadOnlyMemory(decode header))
                use payloadJson = JsonDocument.Parse(ReadOnlyMemory(decode payload))
                let algorithm = headerJson.RootElement.GetProperty("alg")
                algorithm.ValueKind = JsonValueKind.String
                && not (String.IsNullOrWhiteSpace(algorithm.GetString()))
                && not (String.Equals(algorithm.GetString(), "none", StringComparison.OrdinalIgnoreCase))
                && payloadJson.RootElement.ValueKind = JsonValueKind.Object
                && (decode signature).Length > 0
            | _ -> false
        with
        | :? FormatException
        | :? JsonException
        | :? InvalidOperationException
        | :? Collections.Generic.KeyNotFoundException -> false

    let private validate name (contents: string) =
        let assertion = contents.Trim()
        if not (isSignedJwt assertion) then
            invalidOp (sprintf "%s must contain a nonempty signed JWT assertion." name)
        assertion

    let internal check source =
        match source with
        | AzurePipelines _ -> ()
        | AssertionFile(variable, path) ->
            let contents =
                try File.ReadAllText path with
                | :? IOException
                | :? UnauthorizedAccessException
                | :? ArgumentException
                | :? NotSupportedException -> raise (unreadable variable)
            validate variable contents |> ignore

    let private readFile cancellationToken variable path =
        task {
            try
                let! contents = File.ReadAllTextAsync(path, cancellationToken)
                return validate variable contents
            with
            | :? IOException
            | :? UnauthorizedAccessException
            | :? ArgumentException
            | :? NotSupportedException -> return raise (unreadable variable)
        }

    let private readOidcResponse cancellationToken (response: HttpResponseMessage) =
        task {
            if not response.IsSuccessStatusCode then
                invalidOp (sprintf "Azure Pipelines OIDC request failed (HTTP %d)." (int response.StatusCode))
            use! body = response.Content.ReadAsStreamAsync cancellationToken
            use! document = JsonDocument.ParseAsync(body, cancellationToken = cancellationToken)
            match document.RootElement.ValueKind with
            | JsonValueKind.Object ->
                match document.RootElement.TryGetProperty "oidcToken" with
                | true, value when value.ValueKind = JsonValueKind.String ->
                    let assertion =
                        try value.GetString()
                        with :? InvalidOperationException ->
                            invalidOp "Azure Pipelines OIDC response contains an invalid oidcToken."
                    return validate "Azure Pipelines OIDC response" assertion
                | _ -> return invalidOp "Azure Pipelines OIDC response is missing oidcToken."
            | _ -> return invalidOp "Azure Pipelines OIDC response must be a JSON object."
        }

    let private requestOidc (client: HttpClient) (cancellationToken: CancellationToken) endpoint connectionId =
        task {
            cancellationToken.ThrowIfCancellationRequested()
            let uri = UriBuilder(endpoint: Uri)
            uri.Query <- $"api-version=7.1-preview.1&serviceConnectionId={connectionId:D}"
            use request = new HttpRequestMessage(HttpMethod.Post, uri.Uri)
            request.Headers.Authorization <- AuthenticationHeaderValue("Bearer", jobToken ())
            try
                use! response = client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                return! readOidcResponse cancellationToken response
            with
            | :? OperationCanceledException as error ->
                return raise (OperationCanceledException(error.CancellationToken))
            | :? HttpRequestException
            | :? IOException
            | :? JsonException -> return invalidOp "Azure Pipelines OIDC request or response failed."
        }

    let internal readWith (client: HttpClient) cancellationToken source =
        match source with
        | AssertionFile(variable, path) -> readFile cancellationToken variable path
        | AzurePipelines(endpoint, connectionId) -> requestOidc client cancellationToken endpoint connectionId

    /// Gets the current local assertion or requests a fresh Azure Pipelines assertion.
    let readAsync cancellationToken source =
        match source with
        | AssertionFile(variable, path) -> readFile cancellationToken variable path
        | AzurePipelines _ -> readWith client.Value cancellationToken source

/// Environment contract shared by the test suites and preview integration preflight.
type Settings =
    { AppId: Guid
      ReaderAppId: Guid
      ReaderAssertion: AssertionSource
      WriterAppId: Guid
      WriterAssertion: AssertionSource
      AdminAppId: Guid
      AdminAssertion: AssertionSource
      TenantId: Guid }
with
    member x.Audience = sprintf "api://%O" x.AppId
    member x.Scope = x.Audience + "/.default"
    member x.Authority = sprintf "https://login.microsoftonline.com/%O" x.TenantId |> Uri

    /// Loads and validates configuration without reading an assertion or making a request.
    static member Load() =
        let appId = id "AAD_TEST_APP_ID"
        let tenantId = id "AAD_TEST_TENANT_ID"
        let reader = id "AAD_TEST_READER_APP_ID"
        let writer = id "AAD_TEST_WRITER_APP_ID"
        let admin = id "AAD_TEST_ADMIN_APP_ID"
        [reader; writer; admin]
        |> requireDistinct
            "AAD_TEST_READER_APP_ID, AAD_TEST_WRITER_APP_ID, and AAD_TEST_ADMIN_APP_ID must identify distinct applications."
        let readerAssertion, writerAssertion, adminAssertion = AssertionSource.loadRoles ()
        { AppId = appId
          TenantId = tenantId
          ReaderAppId = reader
          ReaderAssertion = readerAssertion
          WriterAppId = writer
          WriterAssertion = writerAssertion
          AdminAppId = admin
          AdminAssertion = adminAssertion }

[<RequireQualifiedAccess>]
module Settings =
    /// Checks local files; the Azure Pipelines source is validated without making a request.
    let validateAssertions settings =
        [settings.ReaderAssertion; settings.WriterAssertion; settings.AdminAssertion]
        |> List.iter AssertionSource.check
