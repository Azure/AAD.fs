#!/usr/bin/env -S dotnet fsi
#load "../build.fsx"

open System
open System.IO
open System.IO.Compression
open System.Net
open System.Net.Http
open System.Text
open System.Diagnostics
open System.Threading.Tasks
open System.Reflection.Metadata
open System.Reflection.PortableExecutable
open System.Text.Json
open System.Text.RegularExpressions
open System.Xml.Linq
open Build.Pipeline

// Child mode isolates expected NuGet verification diagnostics from successful test output.
match fsi.CommandLineArgs |> Array.skip 1 with
| [| "--verify-package"; path |] ->
    Signing.verifyPackage path
    exit 0
| [| "--hang" |] ->
    System.Threading.Thread.Sleep 60000
    exit 0
| _ -> ()

let dotnetOutput (arguments: string list) (variables: (string * string) list) =
    let start = ProcessStartInfo("dotnet", WorkingDirectory = Build.root, RedirectStandardOutput = true, RedirectStandardError = true)
    arguments |> List.iter start.ArgumentList.Add
    for name in ["BUILD_REPOSITORY_NAME"; "BUILD_REASON"; "BUILD_SOURCEBRANCH"; "AVS_OSS_TOKEN"; "PREVIEW_FEED_TOKEN"] do
        start.Environment.Remove name |> ignore
    for name, value in variables do start.Environment[name] <- value
    let output = StringBuilder()
    use child = new Process(StartInfo = start)
    child.OutputDataReceived.Add(fun e -> if not (isNull e.Data) then lock output (fun () -> output.AppendLine e.Data |> ignore))
    child.ErrorDataReceived.Add(fun e -> if not (isNull e.Data) then lock output (fun () -> output.AppendLine e.Data |> ignore))
    child.Start() |> ignore
    child.BeginOutputReadLine()
    child.BeginErrorReadLine()
    if not (child.WaitForExit(120000)) then
        child.Kill(true)
        failwith "Build probe timed out."
    child.WaitForExit()
    child.ExitCode, output.ToString()

let mutable count = 0
let check name condition =
    if not condition then failwithf "FAIL: %s" name
    count <- count + 1
    printfn "PASS: %s" name

let rejects name (message: string) action =
    let error = try action (); "" with e -> e.Message
    check name (error <> "" && error.Contains(message, StringComparison.Ordinal))

let assertPreviewPreflightRejectsMissingCredentials () =
    let settings =
        ["AAD_TEST_ASSERTION_SOURCE", "file"
         "AAD_TEST_APP_ID", "11111111-1111-1111-1111-111111111111"
         "AAD_TEST_TENANT_ID", "22222222-2222-2222-2222-222222222222"
         "AAD_TEST_READER_APP_ID", "33333333-3333-3333-3333-333333333333"
         "AAD_TEST_WRITER_APP_ID", "44444444-4444-4444-4444-444444444444"
         "AAD_TEST_ADMIN_APP_ID", "55555555-5555-5555-5555-555555555555"
         "AAD_TEST_READER_SERVICE_CONNECTION_ID", "66666666-6666-6666-6666-666666666666"
         "AAD_TEST_WRITER_SERVICE_CONNECTION_ID", "77777777-7777-7777-7777-777777777777"
         "AAD_TEST_ADMIN_SERVICE_CONNECTION_ID", "88888888-8888-8888-8888-888888888888"
         "SYSTEM_OIDCREQUESTURI", "https://dev.azure.com/example/project/_apis/distributedtask/hubs/build/plans/123/jobs/456/oidctoken"
         "SYSTEM_ACCESSTOKEN", null]
    let previous = settings |> List.map (fun (name, _) -> name, Environment.GetEnvironmentVariable name)
    try
        for name, value in settings do Environment.SetEnvironmentVariable(name, value)
        rejects "preview refuses local file mode" "AAD_TEST_ASSERTION_SOURCE" assertPreviewIntegrationSettings
        Environment.SetEnvironmentVariable("AAD_TEST_ASSERTION_SOURCE", "azure-pipelines")
        rejects "preview rejects a missing job token" "SYSTEM_ACCESSTOKEN" assertPreviewIntegrationSettings
    finally
        for name, value in previous do Environment.SetEnvironmentVariable(name, value)

assertPreviewPreflightRejectsMissingCredentials ()

let previewOidcEndpoint = "https://dev.azure.com/example/project/_apis/distributedtask/hubs/build/plans/123/jobs/456/oidctoken"
let previewTokenSettings =
    ["TF_BUILD", "true"
     "PREVIEW_FEED_TOKEN", null
     "PREVIEW_FEED_TENANT_ID", "11111111-1111-1111-1111-111111111111"
     "PREVIEW_FEED_CLIENT_ID", "22222222-2222-2222-2222-222222222222"
     "PREVIEW_FEED_SERVICE_CONNECTION_ID", "33333333-3333-3333-3333-333333333333"
     "SYSTEM_OIDCREQUESTURI", previewOidcEndpoint + "?discard=untrusted"
     "SYSTEM_ACCESSTOKEN", "synthetic-job-token"
     "PATH", Path.Combine(Path.GetTempPath(), "aad-no-cli-" + Guid.NewGuid().ToString("N"))]

let withEnvironment settings action =
    task {
        let previous = settings |> List.map (fun (name, _) -> name, Environment.GetEnvironmentVariable name)
        try
            for name, value in settings do Environment.SetEnvironmentVariable(name, value)
            return! action ()
        finally
            for name, value in previous do Environment.SetEnvironmentVariable(name, value)
    }

let runContract (work: Task) = work.GetAwaiter().GetResult()

let tokenResponse status json =
    new HttpResponseMessage(status, Content = new StringContent(json: string))

let previewClient send =
    let handler =
        { new HttpMessageHandler() with
            override _.SendAsync(request, cancellationToken) = send request cancellationToken }
    new HttpClient(handler)

let previewAssertion = "eyJhbGciOiJSUzI1NiJ9.e30.YQ"

let rejectsPreview name (message: string) (action: unit -> Task<'a>) =
    task {
        try
            let! _ = action ()
            failwithf "FAIL: %s (operation succeeded)" name
        with :? InvalidOperationException as error ->
            check name
                (error.Message.Contains(message, StringComparison.Ordinal)
                 && (["sensitive-invalid-input"; "synthetic-job-token"; previewAssertion]
                     |> List.forall (fun value -> not (error.ToString().Contains value))))
    }

let assertPreviewTokenExchange () =
    withEnvironment previewTokenSettings (fun () -> task {
        let mutable requests = 0
        let mutable rejectExchange = false
        use client = previewClient (fun request cancellationToken -> task {
            requests <- requests + 1
            check "preview sends cancellable POST requests" (request.Method = HttpMethod.Post && cancellationToken.CanBeCanceled)
            match requests with
            | 1 ->
                let query = "?api-version=7.1-preview.1&serviceConnectionId=33333333-3333-3333-3333-333333333333"
                check "preview requests the configured service connection using the job bearer token"
                    (request.RequestUri.AbsoluteUri = previewOidcEndpoint + query
                     && string request.Headers.Authorization = "Bearer synthetic-job-token")
                return tokenResponse HttpStatusCode.OK (sprintf """{"oidcToken":"%s"}""" previewAssertion)
            | 2 when rejectExchange ->
                return tokenResponse HttpStatusCode.Unauthorized ("sensitive-invalid-input synthetic-job-token " + previewAssertion)
            | 2 ->
                let! body = request.Content.ReadAsStringAsync cancellationToken
                let fields =
                    body.Split('&')
                    |> Array.map (fun pair ->
                        let parts = pair.Split('=', 2)
                        parts[0], WebUtility.UrlDecode parts[1])
                    |> Map.ofArray
                check "preview exchanges only with the configured tenant, without forwarding the job token"
                    (request.RequestUri.AbsoluteUri = "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/oauth2/v2.0/token"
                     && isNull request.Headers.Authorization
                     && request.Content.Headers.ContentType.MediaType = "application/x-www-form-urlencoded")
                check "preview exchanges the assertion for an Azure DevOps application token"
                    (fields = Map.ofList
                        ["client_id", "22222222-2222-2222-2222-222222222222"
                         "scope", "499b84ac-1321-427f-aa17-267ca6975798/.default"
                         "grant_type", "client_credentials"
                         "client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
                         "client_assertion", previewAssertion])
                return tokenResponse HttpStatusCode.OK """{"token_type":"Bearer","expires_in":3600,"access_token":"synthetic-preview-token"}"""
            | _ -> return failwith "Unexpected preview authentication request." })
        let getToken () = previewAccessTokenWith client
        let! token = getToken ()
        check "ADO preview obtains a feed token without Azure CLI" (token = "synthetic-preview-token" && requests = 2)
        requests <- 0
        rejectExchange <- true
        do! rejectsPreview "Entra rejection does not expose credentials or response content" "HTTP 401" getToken
    })

let assertPreviewTokenConfiguration () =
    withEnvironment previewTokenSettings (fun () -> task {
        use client = previewClient (fun _ _ -> failwith "Invalid configuration or an explicit override must not reach HTTP.")
        let getToken () = previewAccessTokenWith client
        for name, invalid in
            ["PREVIEW_FEED_TENANT_ID", null
             "PREVIEW_FEED_SERVICE_CONNECTION_ID", "$(sensitive-invalid-input)"
             "PREVIEW_FEED_TOKEN", "$(sensitive-invalid-input)"] do
            do! withEnvironment [(name, invalid)] (fun () ->
                rejectsPreview $"preview rejects missing or unresolved {name} before HTTP" name getToken)
        do! withEnvironment ["PREVIEW_FEED_TENANT_ID", null; "PREVIEW_FEED_TOKEN", "explicit-token"] (fun () -> task {
            let! token = getToken ()
            check "explicit preview token bypasses federation configuration and HTTP" (token = "explicit-token")
        })
    })

runContract (assertPreviewTokenExchange ())
runContract (assertPreviewTokenConfiguration ())

// Each job starts on a fresh agent: a bootstrap in another job is not sufficient.
let pipelineJob relative name =
    let yaml = File.ReadAllText(Path.Combine(Build.root, ".pipelines", relative))
    let jobs = Text.RegularExpressions.Regex.Matches(yaml, @"(?m)^( *)- job: (\w+)\s*$")
    let job = jobs |> Seq.cast<Text.RegularExpressions.Match> |> Seq.find (fun job -> job.Groups[2].Value = name)
    let following = jobs |> Seq.cast<Text.RegularExpressions.Match> |> Seq.tryFind (fun next -> next.Index > job.Index)
    yaml.Substring(job.Index, (following |> Option.map _.Index |> Option.defaultValue yaml.Length) - job.Index)

for relative, name, artifactOnly in
    ["build.yml", "Build", false
     "azure-pipelines-preview.yml", "build", false
     "azure-pipelines-preview.yml", "integration", false
     "OneBranch.Official.yml", "build", false
     "OneBranch.Official.yml", "publish", true] do
    let job = pipelineJob relative name
    let bootstrap = Text.RegularExpressions.Regex.Match(job, @"(?m)^( *)- task: UseDotNet@2\s*\r?\n(?:(?!\1- ).*(?:\r?\n|$))*")
    let entrypoint = job.IndexOf("build.fsx", StringComparison.Ordinal)
    check $"{relative}/{name} installs global.json SDK before its first entrypoint"
        (bootstrap.Success && entrypoint > bootstrap.Index + bootstrap.Length
         && Text.RegularExpressions.Regex.IsMatch(bootstrap.Value, @"(?m)^\s+useGlobalJson: true\s*$"))
    if artifactOnly then
        check "artifact-only release locates global.json in the downloaded drop"
            (Text.RegularExpressions.Regex.IsMatch(bootstrap.Value, @"(?m)^\s+workingDirectory: ['""]?\$\(Pipeline.Workspace\)[/\\]drop['""]?\s*$"))

let previewJob = pipelineJob "azure-pipelines-preview.yml" "integration"
let previewSteps markers =
    let positions = markers |> List.map (fun (marker: string) -> previewJob.IndexOf(marker, StringComparison.Ordinal))
    List.forall (fun index -> index >= 0) positions
    && (positions |> List.pairwise |> List.forall (fun (before, after) -> before < after))
check "trust precedes the same-stage protected connection references and the live gate"
    (previewSteps ["-t check-trust"; "each role in split('Reader,Writer,Admin', ',')"; "- task: AzureCLI@2"
                   "condition: eq(1, 0)"; "azureSubscription: AAD-fs-Test-${{ role }}"; "-t preview-integration"])

let yamlBlocks header (yaml: string) =
    let pattern = @"(?m)^( *)" + Regex.Escape header + @"[ \t]*\r?\n(?:^\1 +[^\r\n]*(?:\r?\n|$)|^[ \t]*\r?\n)*"
    Regex.Matches(yaml, pattern) |> Seq.cast<Match>

let yamlLine line (block: Match) =
    Regex.IsMatch(block.Value, @"(?m)^ +" + Regex.Escape line + @"[ \t]*\r?$")

let oneBlock label blocks =
    match Seq.tryExactlyOne blocks with
    | Some block -> block
    | None -> failwithf "FAIL: expected one %s" label

let previewIntegration = previewJob |> yamlBlocks "- script: ./build.fsx -t preview-integration" |> oneBlock "preview integration step"
let previewResults = previewJob |> yamlBlocks "- task: PublishTestResults@2" |> oneBlock "preview integration results step"
let publisherDeclaration =
    previewJob
    |> yamlBlocks "- task: AzureCLI@2"
    |> Seq.filter (yamlLine "azureSubscription: AAD-fs-Preview-Feed")
    |> oneBlock "protected preview publisher declaration"
let previewPublish = previewJob |> yamlBlocks "- script: ./build.fsx -t preview-publish" |> oneBlock "live preview publish script"

check "the protected preview publisher declaration is always skipped"
    (yamlLine "condition: eq(1, 0)" publisherDeclaration)
check "preview runs integration and publishes its evidence before the publisher declaration and live publish script"
    ([previewIntegration; previewResults; publisherDeclaration; previewPublish]
     |> List.pairwise |> List.forall (fun (before, after) -> before.Index < after.Index))
check "preview publish only runs after successful preceding steps"
    (let condition = Regex.Match(previewPublish.Value, @"(?m)^ +condition:[ \t]*([^\r\n]*)")
     not condition.Success || condition.Groups[1].Value.Trim() = "succeeded()")
check "the live preview publish script uses the display name required by promotion"
    (yamlLine ("displayName: " + publishTask) previewPublish)
let previewPublishEnv = previewPublish.Value |> yamlBlocks "env:" |> oneBlock "preview publish environment"
for mapping in
    ["ARTIFACT_DIRECTORY: $(Pipeline.Workspace)/drop"
     "PREVIEW_FEED: $(PREVIEW_FEED)"
     "PREVIEW_FEED_TENANT_ID: $(PREVIEW_FEED_TENANT_ID)"
     "PREVIEW_FEED_CLIENT_ID: $(PREVIEW_FEED_CLIENT_ID)"
     "PREVIEW_FEED_SERVICE_CONNECTION_ID: $(PREVIEW_FEED_SERVICE_CONNECTION_ID)"
     "SYSTEM_ACCESSTOKEN: $(System.AccessToken)"
     "SYSTEM_OIDCREQUESTURI: $(System.OidcRequestUri)"] do
    check ("the live preview publish script maps " + mapping.Split(':')[0]) (yamlLine mapping previewPublishEnv)

let integrationStep = previewIntegration.Value
check "the live test step gets the OIDC endpoint and job token"
    (["AAD_TEST_ASSERTION_SOURCE: azure-pipelines"; "SYSTEM_ACCESSTOKEN: $(System.AccessToken)"
      "SYSTEM_OIDCREQUESTURI: $(System.OidcRequestUri)"]
     |> List.forall integrationStep.Contains)
for role in ["Reader"; "Writer"; "Admin"] do
    let name = sprintf "AAD_TEST_%s_SERVICE_CONNECTION_ID" (role.ToUpperInvariant())
    check $"preview maps the {role} service connection into the live test step"
        (integrationStep.Contains(sprintf "%s: $(%s)" name name))

let timer = Stopwatch.StartNew()
rejects "hung integration child process is killed at deadline" "timeout" (fun () ->
    runTimed (TimeSpan.FromMilliseconds 100.) Build.root "dotnet"
        ["fsi"; Path.Combine(__SOURCE_DIRECTORY__, "Pipeline.Tests.fsx"); "--hang"])
check "timeout boundary is bounded rather than waiting on child" (timer.Elapsed < TimeSpan.FromSeconds 10.)

check "build id and offset version" (packageVersion "42" "1000" "### 7.0.0" = "7.0.1042")
check "local ci keeps baseline zero version" (buildVersion false None None None "### 7.0.0" = "0.0.0")
check "local ci keeps BUILD_NUMBER" (buildVersion false None None (Some "123") "### 7.0.0" = "7.0.123")
check "local ci keeps zero BUILD_NUMBER" (buildVersion false None None (Some "0") "### 7.0.0" = "7.0.0")
check "explicit local pipeline numbering accepted" (buildVersion false (Some "42") (Some "1000") None "### 7.0.0" = "7.0.1042")
rejects "ADO never defaults missing build id" "BUILD_BUILDID" (fun () -> buildVersion true None (Some "0") None "### 7.0.0" |> ignore)
rejects "ADO never defaults missing offset" "PACKAGE_PATCH_OFFSET" (fun () -> buildVersion true (Some "42") None None "### 7.0.0" |> ignore)
let previousPaths = ["TF_BUILD"; "ARTIFACT_DIRECTORY"; "CHECK_DIRECTORY"] |> List.map (fun name -> name, Environment.GetEnvironmentVariable name)
try
    Environment.SetEnvironmentVariable("TF_BUILD", "true")
    Environment.SetEnvironmentVariable("ARTIFACT_DIRECTORY", null)
    rejects "ADO artifact location stays required" "ARTIFACT_DIRECTORY" (fun () -> artifactDirectory () |> ignore)
    Environment.SetEnvironmentVariable("TF_BUILD", null)
    check "local artifact default is in ignored nugets output"
        (artifactDirectory () = Path.Combine(Build.root, "nugets/pipeline-drop"))
    Environment.SetEnvironmentVariable("CHECK_DIRECTORY", null)
    let mutable checkScratch = ""
    rejects "temporary local checks propagate errors" "deliberate check failure" (fun () ->
        withCheckDirectory (fun path ->
            checkScratch <- path
            check "local checks get existing external scratch"
                (Directory.Exists path && not (path.StartsWith(Build.root + string Path.DirectorySeparatorChar)))
            failwith "deliberate check failure"))
    check "temporary local check scratch cleaned" (not (Directory.Exists checkScratch))
    Environment.SetEnvironmentVariable("TF_BUILD", "true")
    rejects "ADO check scratch stays required" "CHECK_DIRECTORY" (fun () -> withCheckDirectory ignore)
finally
    for name, value in previousPaths do Environment.SetEnvironmentVariable(name, value)
check "assembly patch bounded" (packageVersion "65000" "534" "### 7.0.0" = "7.0.65534")
for value in ["65535"; "4294967295"] do
    rejects "overflow rejected" "65534" (fun () -> packageVersion value "1" "### 7.0.0" |> ignore)
for value in ["0"; ""; "-1"; "$(BUILD_BUILDID)"] do
    rejects "invalid build id" "BUILD_BUILDID" (fun () -> packageVersion value "0" "### 7.0.0" |> ignore)
check "CI retains heading suffix" (packageVersion "42" "0" "### 7.0.0-beta" = "7.0.42-beta")
rejects "preview requires numeric heading" "numeric" (fun () -> releaseVersion "42" "0" "### 7.0.0-beta" |> ignore)
check "preview suffix" (previewOf "7.0.42" = "7.0.42-preview")
rejects "unset preview run rejected before fetch" "PREVIEW_RUN_ID" (fun () -> previewRunId "0" |> ignore)
for reason in ["IndividualCI"; "BatchedCI"; "Manual"] do
    check "master trusted" (canTest "Azure/AAD.fs" reason "refs/heads/master")
for repo, reason, branch in
    ["fork/AAD.fs", "Manual", "refs/heads/master"
     "Azure/AAD.fs", "PullRequest", "refs/heads/master"
     "Azure/AAD.fs", "Manual", "refs/pull/1/merge"
     "Azure/AAD.fs", "Schedule", "refs/heads/master"] do
    check "untrusted integration denied" (not (canTest repo reason branch))
check "manual opted-in release" (canRelease "Azure/AAD.fs" "Manual" "refs/heads/master" "true")
check "CI cannot release" (not (canRelease "Azure/AAD.fs" "IndividualCI" "refs/heads/master" "true"))
check "release opt-in required" (not (canRelease "Azure/AAD.fs" "Manual" "refs/heads/master" "false"))

let scratch =
    match fsi.CommandLineArgs |> Array.skip 1 with
    | [| path |] -> Path.GetFullPath path
    | _ -> Path.Combine(Path.GetTempPath(), "aad-pipeline-checks")
if scratch.StartsWith(Build.root + string Path.DirectorySeparatorChar, StringComparison.Ordinal) then
    failwith "CHECK_DIRECTORY must be outside the repository."
Directory.CreateDirectory scratch |> ignore

let fixture = Path.Combine(scratch, Guid.NewGuid().ToString("N"))
Directory.CreateDirectory fixture |> ignore

let assertStagedBuildLoads () =
    let staging = Directory.CreateTempSubdirectory("aad-staged-build-").FullName
    try
        stageReleaseTools staging
        let code, output = dotnetOutput ["fsi"; Path.Combine(staging, "build.fsx"); "--list"] []
        check "artifact-only build entrypoint loads its shared settings source" (code = 0 && output.Contains "publish")
    finally
        Directory.Delete(staging, true)

assertStagedBuildLoads ()

let writeZip path (entries: (string * byte[]) list) =
    use stream = File.Create path
    use zip = new ZipArchive(stream, ZipArchiveMode.Create)
    for name, bytes in entries do
        let entry = zip.CreateEntry name
        use target = entry.Open()
        target.Write bytes

let bytes (value: string) = Encoding.UTF8.GetBytes value
let version = "7.0.42-preview"
let manifest id =
    $"""<package><metadata><id>{id}</id><version>{version}</version><dependencies><group targetFramework="net8.0"><dependency id="AAD.fs" version="[{version}, )" /><dependency id="Other" version="[2.0.0, )" /></group></dependencies></metadata></package>"""
let entries id =
    [ id + ".nuspec", bytes (manifest id)
      $"lib/net8.0/{id}.dll", [|1uy; 2uy|]
      $"lib/net10.0/{id}.dll", [|3uy; 4uy|]
      "package/services/metadata/core-properties/test.psmdcp", bytes $"<coreProperties><version>{version}</version></coreProperties>"
      "README.md", bytes "unchanged" ]

try
    let nuget = Path.Combine(fixture, "nuget")
    Directory.CreateDirectory nuget |> ignore
    for id in Build.packages do
        writeZip (Path.Combine(nuget, $"{id}.{version}.nupkg")) (entries id)
    check "all four dual-target packages accepted" ((packageFiles version nuget).Length = 4)
    let extra = Path.Combine(nuget, "Unexpected.7.0.42-preview.nupkg")
    writeZip extra (entries "Unexpected")
    rejects "extra package denied" "exactly" (fun () -> packageFiles version nuget |> ignore)
    File.Delete extra
    let primary = Path.Combine(nuget, $"AAD.fs.{version}.nupkg")
    File.Delete primary
    writeZip primary (entries "AAD.fs" |> List.filter (fun (name, _) -> not (name.Contains "net8.0")))
    rejects "missing TFM denied" "library" (fun () -> packageFiles version nuget |> ignore)
    File.Delete primary
    writeZip primary (entries "AAD.fs")
    let promoted = Path.Combine(fixture, "promoted.nupkg")
    let signed = Map.ofList [ "lib/net8.0/AAD.fs.dll", [|11uy|]; "lib/net10.0/AAD.fs.dll", [|12uy|] ]
    writePromoted signed version "7.0.42" primary promoted
    assertPromoted signed version "7.0.42" primary promoted
    inspect promoted (fun zip ->
        use manifest = new MemoryStream(entryBytes (zip.GetEntry "AAD.fs.nuspec"))
        let doc = XDocument.Load manifest
        let dependencies = doc.Descendants() |> Seq.filter (fun e -> e.Name.LocalName = "dependency") |> Seq.toList
        check "intra-set dependency promoted" (dependencies[0].Attribute(XName.Get "version").Value = "[7.0.42, )")
        check "external dependency unchanged" (dependencies[1].Attribute(XName.Get "version").Value = "[2.0.0, )")
        check "net8 signed binary replaced" (entryBytes (zip.GetEntry "lib/net8.0/AAD.fs.dll") = [|11uy|])
        check "net10 signed binary replaced" (entryBytes (zip.GetEntry "lib/net10.0/AAD.fs.dll") = [|12uy|])
        check "unrelated payload retained" (entryBytes (zip.GetEntry "README.md") = bytes "unchanged"))
    let altered = Path.Combine(fixture, "altered.nupkg")
    let alteredEntries =
        inspect promoted (fun zip ->
            zip.Entries |> Seq.map (fun entry ->
                entry.FullName, if entry.FullName = "README.md" then bytes "injected" else entryBytes entry) |> Seq.toList)
    writeZip altered alteredEntries
    rejects "promotion rejects unrelated payload changes" "Promoted entry differs" (fun () ->
        assertPromoted signed version "7.0.42" primary altered)
    inspect promoted (fun zip ->
        use stream = new MemoryStream(entryBytes (zip.GetEntry "package/services/metadata/core-properties/test.psmdcp"))
        let document = XDocument.Load stream
        check "core properties version promoted" (document.Root.Element(XName.Get "version").Value = "7.0.42"))
    let mismatched = Path.Combine(fixture, "mismatched.nupkg")
    let badEntries =
        entries "AAD.fs" |> List.map (fun (name, data) ->
            name, if name.EndsWith(".nuspec") then
                      bytes ((manifest "AAD.fs").Replace($"version=\"[{version}, )\"", $"version=\"[{version}.1, )\""))
                  else data)
    writeZip mismatched badEntries
    rejects "dependency version prefix cannot masquerade as tested preview" "unexpected version" (fun () ->
        writePromoted signed version "7.0.42" mismatched (Path.Combine(fixture, "invalid-promotion.nupkg")))
    let results = Path.Combine(fixture, "results")
    Directory.CreateDirectory results |> ignore
    let trx total executed passed failed =
        $"""<TestRun><ResultSummary><Counters total="{total}" executed="{executed}" passed="{passed}" failed="{failed}"/></ResultSummary></TestRun>"""
    rejects "empty results denied" "results" (fun () -> assertResults ["AAD.Test"; "AAD.tasks.Test"] results)
    for project in ["AAD.Test"; "AAD.tasks.Test"] do
        File.WriteAllText(Path.Combine(results, project + ".trx"), trx 2 2 2 0)
    assertResults ["AAD.Test"; "AAD.tasks.Test"] results
    check "both projects have executed evidence" true
    File.WriteAllText(Path.Combine(results, "AAD.tasks.Test.trx"), trx 2 1 1 0)
    rejects "skipped integration denied" "every test" (fun () -> assertResults ["AAD.Test"; "AAD.tasks.Test"] results)
    File.WriteAllText(Path.Combine(results, "AAD.tasks.Test.trx"), trx 2 2 1 1)
    rejects "failing integration denied" "every test" (fun () -> assertResults ["AAD.Test"; "AAD.tasks.Test"] results)
    let provenance = Path.Combine(fixture, "provenance")
    Directory.CreateDirectory provenance |> ignore
    // A forged or incomplete record must not become sufficient release evidence.
    File.WriteAllText(Path.Combine(provenance, "promotion.json"),
        """{"previewRunId":42,"sourceVersion":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","previewVersion":"7.0.42-preview","version":"7.0.42","packageHashes":{},"testHashes":{}}""")
    rejects "empty promotion evidence denied" "evidence" (fun () -> readPromotion provenance |> ignore)
    let commit = String.replicate 40 "a"
    let goodRun = $"""{{"id":42,"status":"completed","result":"succeeded","definition":{{"name":"AAD.fs-Preview"}},"repository":{{"id":"Azure/AAD.fs","type":"GitHub"}},"sourceBranch":"refs/heads/master","reason":"manual","sourceVersion":"{commit}"}}"""
    check "trusted completed preview accepted" (previewRunCommit 42u goodRun = commit)
    for before, after in ["succeeded", "failed"; "AAD.fs-Preview", "AAD.fs-PR"; "refs/heads/master", "refs/heads/feature"; "manual", "pullRequest"; "Azure/AAD.fs", "fork/AAD.fs"] do
        rejects "untrusted provenance denied" "Preview run" (fun () -> previewRunCommit 42u (goodRun.Replace(before, after)) |> ignore)
    rejects "missing timeline denied" "timeline" (fun () -> assertPreviewTimeline 42u """{"records":[]}""")
    let timeline =
        """{"records":[
        {"id":"build-stage","type":"Stage","identifier":"build","state":"completed","result":"succeeded"},
        {"id":"integration-stage","type":"Stage","identifier":"integration","state":"completed","result":"succeeded"},
        {"id":"integration-job","type":"Job","identifier":"integration.integration.__default","state":"completed","result":"succeeded"},
        {"id":"test-task","type":"Task","parentId":"integration-job","name":"Test the packaged binaries with the dedicated Entra applications","state":"completed","result":"succeeded"},
        {"id":"publish-task","type":"Task","parentId":"integration-job","name":"Publish the tested previews to the preview feed","state":"completed","result":"succeeded"}]}"""
    assertPreviewTimeline 42u timeline
    check "full trusted timeline accepted" true
    for changed in [timeline.Replace("succeeded", "skipped"); timeline.Replace("\"parentId\":\"integration-job\"", "\"parentId\":\"other-job\"")] do
        rejects "skipped or misplaced timeline tasks denied" "timeline" (fun () -> assertPreviewTimeline 42u changed)
    let dll = Reflection.Assembly.Load("Fake.Core.Target").Location
    let originalPe = File.ReadAllBytes dll
    let peStart = BitConverter.ToInt32(originalPe, 0x3c)
    let optionalStart = peStart + 24
    let certificateSlot = optionalStart + (if BitConverter.ToUInt16(originalPe, optionalStart) = 0x20bus then 112 else 96) + 32
    let certificateOffset = BitConverter.ToInt32(originalPe, certificateSlot)
    let unsignedPe =
        if certificateOffset = 0 then Array.copy originalPe else originalPe[..certificateOffset - 1]
    Array.Clear(unsignedPe, certificateSlot, 8)
    let appendCertificate (payload: byte[]) =
        let aligned = (payload.Length + 7) &&& ~~~7
        let signed = Array.zeroCreate<byte> (aligned + 16)
        Array.Copy(payload, signed, payload.Length)
        Array.Copy(BitConverter.GetBytes aligned, 0, signed, certificateSlot, 4)
        Array.Copy(BitConverter.GetBytes 16, 0, signed, certificateSlot + 4, 4)
        Array.Copy(BitConverter.GetBytes 16, 0, signed, aligned, 4)
        signed[aligned + 4] <- 0uy
        signed[aligned + 5] <- 2uy
        signed[aligned + 6] <- 2uy
        Array.Copy(BitConverter.GetBytes 123456u, 0, signed, optionalStart + 64, 4)
        signed
    let signedOnly = appendCertificate unsignedPe
    assertSignedPayload unsignedPe signedOnly
    check "Authenticode-only checksum/directory/table changes preserve payload" true
    let tamperedPe = Array.copy signedOnly
    use sourcePe = new PEReader(new MemoryStream(unsignedPe))
    let section = sourcePe.PEHeaders.SectionHeaders[0]
    tamperedPe[section.PointerToRawData + 16] <- tamperedPe[section.PointerToRawData + 16] ^^^ 1uy
    rejects "same-version signed DLL with altered payload denied" "payload" (fun () -> assertSignedPayload unsignedPe tamperedPe)
    let frameworkDll = typeof<System.Text.Json.JsonSerializer>.Assembly.Location
    let actualSigned = File.ReadAllBytes frameworkDll
    let actualOptional = BitConverter.ToInt32(actualSigned, 0x3c) + 24
    let actualSlot = actualOptional + (if BitConverter.ToUInt16(actualSigned, actualOptional) = 0x20bus then 112 else 96) + 32
    let actualCertificate = BitConverter.ToInt32(actualSigned, actualSlot)
    check "platform fixture really carries a certificate table" (actualCertificate > 0)
    let actualOriginal = actualSigned[..actualCertificate - 1]
    Array.Clear(actualOriginal, actualSlot, 8)
    assertSignedPayload actualOriginal actualSigned
    check "real platform Authenticode transformation accepted" true
    use actualPe = new PEReader(new MemoryStream(actualOriginal))
    let strongName = actualPe.PEHeaders.CorHeader.StrongNameSignatureDirectory
    check "platform fixture really carries a CLR strong-name signature" (strongName.Size > 0)
    let strongNameSection = actualPe.PEHeaders.SectionHeaders |> Seq.find (fun section ->
        strongName.RelativeVirtualAddress >= section.VirtualAddress
        && strongName.RelativeVirtualAddress < section.VirtualAddress + section.VirtualSize)
    let strongNameOffset = strongNameSection.PointerToRawData + strongName.RelativeVirtualAddress - strongNameSection.VirtualAddress
    let changedStrongName = Array.copy actualSigned
    changedStrongName[strongNameOffset] <- changedStrongName[strongNameOffset] ^^^ 1uy
    rejects "CLR strong-name signature bytes are never excluded" "payload" (fun () -> assertSignedPayload actualOriginal changedStrongName)
    let actualMetadata = actualPe.GetMetadataReader()
    let publicKey = actualMetadata.GetBlobBytes(actualMetadata.GetAssemblyDefinition().PublicKey)
    let publicKeyOffset = MemoryExtensions.IndexOf(ReadOnlySpan<byte>(actualSigned), ReadOnlySpan<byte>(publicKey))
    check "strong-name public key fixture located" (publicKey.Length > 0 && publicKeyOffset >= 0)
    let changedIdentity = Array.copy actualSigned
    changedIdentity[publicKeyOffset + publicKey.Length - 1] <- changedIdentity[publicKeyOffset + publicKey.Length - 1] ^^^ 1uy
    rejects "same-version signed DLL cannot change strong-name identity" "payload" (fun () -> assertSignedPayload actualOriginal changedIdentity)
    let libraryVersion = FileVersionInfo.GetVersionInfo(dll).ProductVersion.Split('+')[0]
    let preview = previewOf libraryVersion
    let candidate = Path.Combine(fixture, "candidate")
    let candidateNuget = Path.Combine(candidate, "nuget")
    Directory.CreateDirectory candidateNuget |> ignore
    for id in Build.packages do
        let content =
            entries id |> List.map (fun (name, data) ->
                name, if name.EndsWith(".dll") then File.ReadAllBytes dll else bytes (Encoding.UTF8.GetString(data).Replace(version, preview)))
        writeZip (Path.Combine(candidateNuget, $"{id}.{preview}.nupkg")) content
    for id, project in ["AAD.fs", "AAD.Test"; "AAD.Suave", "AAD.Test"; "AAD.fs.tasks", "AAD.tasks.Test"; "AAD.Giraffe", "AAD.tasks.Test"] do
        let directory = Path.Combine(candidate, "tests", project)
        Directory.CreateDirectory directory |> ignore
        File.Copy(dll, Path.Combine(directory, id + ".dll"))
    for project in testProjects do
        File.Copy(dll, Path.Combine(candidate, "tests", project, project + ".dll"))
    let writeResults kind =
        let directory = Path.Combine(candidate, "results", kind)
        Directory.CreateDirectory directory |> ignore
        for project in testProjects do File.WriteAllText(Path.Combine(directory, project + ".trx"), trx 2 2 2 0)
    writeResults "offline"
    writeJson (Path.Combine(candidate, "packages.json")) (packageHashes preview candidate)
    writeJson (Path.Combine(candidate, "tests.json")) (hashes (Path.Combine(candidate, "tests")))
    writeJson (Path.Combine(candidate, "offline.json")) (hashes (Path.Combine(candidate, "results/offline")))
    verifyPreviewArtifact libraryVersion candidate
    check "complete candidate hash seal and test/package binary correspondence" true
    let testLibrary = Path.Combine(candidate, "tests/AAD.Test/AAD.fs.dll")
    File.AppendAllText(testLibrary, "tamper")
    rejects "test binary tampering denied" "Test binaries" (fun () -> verifyPreviewArtifact libraryVersion candidate)
    File.Copy(dll, testLibrary, true)
    let zipCandidate () =
        let path = Path.Combine(fixture, Guid.NewGuid().ToString("N") + ".zip")
        let content =
            Directory.GetFiles(candidate, "*", SearchOption.AllDirectories)
            |> Array.map (fun file -> "drop/" + Path.GetRelativePath(candidate, file).Replace('\\', '/'), File.ReadAllBytes file) |> Array.toList
        writeZip path content
        File.ReadAllBytes path
    let mutable requests = []
    let client zip (uri: Uri) =
        requests <- uri.AbsoluteUri :: requests
        let content =
            if uri.AbsolutePath.EndsWith("/timeline") then bytes timeline
            elif uri.AbsolutePath.EndsWith("/artifacts") then bytes """{"name":"drop","resource":{"downloadUrl":"https://dev.azure.com/avs-oss/Public/drop.zip"}}"""
            elif uri.AbsolutePath.EndsWith("/drop.zip") then zip
            else bytes goodRun
        new MemoryStream(content) :> Stream
    rejects "build-only drop cannot be promoted" "results" (fun () ->
        fetchPreview (client (zipCandidate ())) 42u (Path.Combine(fixture, "untested")) |> ignore)
    let publishCandidate () = publishPreview libraryVersion candidate
    let rejectPublish name message =
        withEnvironment ["PREVIEW_FEED", "https://pkgs.dev.azure.com/avs-oss/Public/_packaging/Test/nuget/v3/index.json"
                         "PREVIEW_FEED_TOKEN", "$(UNRESOLVED)"] (fun () -> rejectsPreview name message publishCandidate)
        |> runContract
    rejectPublish "preview publication requires live results before authentication" "results"
    writeResults "integration"
    writeJson (Path.Combine(candidate, "integration.json")) (hashes (Path.Combine(candidate, "results/integration")))
    File.AppendAllText(Path.Combine(candidate, "results/integration/AAD.Test.trx"), "\n")
    rejectPublish "preview publication verifies the live result seal before authentication" "Integration evidence changed"
    writeResults "integration"
    rejectPublish "sealed successful preview reaches feed authentication" "PREVIEW_FEED_TOKEN"
    let artifact = Path.Combine(fixture, "promotion")
    let promotion = fetchPreview (client (zipCandidate ())) 42u artifact
    check "fetch records authenticated run commit" (promotion.SourceVersion = commit)
    check "promotion version comes from preview, not current build" (promotion.Version = libraryVersion)
    let actualPaths = hashes (signingDirectory artifact) |> Map.keys |> Set.ofSeq
    let expectedPaths =
        set ["AAD.fs/lib/net8.0/AAD.fs.dll"; "AAD.fs/lib/net10.0/AAD.fs.dll"
             "AAD.fs.tasks/lib/net8.0/AAD.fs.tasks.dll"; "AAD.fs.tasks/lib/net10.0/AAD.fs.tasks.dll"
             "AAD.Suave/lib/net8.0/AAD.Suave.dll"; "AAD.Suave/lib/net10.0/AAD.Suave.dll"
             "AAD.Giraffe/lib/net8.0/AAD.Giraffe.dll"; "AAD.Giraffe/lib/net10.0/AAD.Giraffe.dll"]
    check "fetch isolates all eight signing paths" (actualPaths = expectedPaths)
    readPromotion artifact |> ignore
    check "promotion retains sealed offline and integration evidence" (promotion.EvidenceHashes.Count = 4)
    let corruptPayloadSeal = promotion.LibraryPayloadHashes |> Map.add "AAD.fs/lib/net8.0/AAD.fs.dll" (String.replicate 64 "0")
    rejects "release validation checks tested DLL payload seal before trusting signer" "payload differs" (fun () ->
        verifyPackagedLibraries libraryVersion corruptPayloadSeal (Path.Combine(candidateNuget, $"AAD.fs.{preview}.nupkg")))
    File.AppendAllText(Path.Combine(artifact, "results/integration/AAD.Test.trx"), "\n")
    rejects "retained evidence tampering denied" "evidence changed" (fun () -> readPromotion artifact |> ignore)
    let requestCount = requests.Length
    rejects "zero fetch id makes no network call" "PREVIEW_RUN_ID" (fun () -> fetchPreview (client [||]) 0u artifact |> ignore)
    check "zero fetch really avoided transport" (requests.Length = requestCount)
    let forged = Path.Combine(fixture, "forged.nupkg")
    writeZip forged ((".signature.p7s", [|1uy; 2uy|]) :: entries "AAD.fs")
    let code, output = dotnetOutput ["fsi"; Path.Combine(__SOURCE_DIRECTORY__, "Pipeline.Tests.fsx"); "--verify-package"; forged] []
    check "signature file alone is insufficient" (code <> 0 && output.Contains "Package signature validation failed")
    let mutable temporaryConfig = ""
    rejects "feed configuration cleanup runs on failure" "deliberate test failure" (fun () ->
        withFeedConfig "https://pkgs.dev.azure.com/avs-oss/Public/_packaging/Test/nuget/v3/index.json" "synthetic-token" (fun config ->
            temporaryConfig <- config
            let document = XDocument.Load config
            check "temporary feed config receives the token, not a command argument"
                (document.Descendants() |> Seq.exists (fun element ->
                    element.Name.LocalName = "add"
                    && element.Attribute(XName.Get "key").Value = "ClearTextPassword"
                    && element.Attribute(XName.Get "value").Value = "synthetic-token"))
            if not (OperatingSystem.IsWindows()) then
                check "temporary token config owner-only"
                    (File.GetUnixFileMode config = (UnixFileMode.UserRead ||| UnixFileMode.UserWrite))
            failwith "deliberate test failure"))
    check "temporary credential config and directory removed"
        (not (File.Exists temporaryConfig || Directory.Exists(Path.GetDirectoryName temporaryConfig)))
    for name in ["PREVIEW_FEED_TOKEN"; "AVS_OSS_TOKEN"] do
        let previous = Environment.GetEnvironmentVariable name
        try
            Environment.SetEnvironmentVariable(name, "$(UNRESOLVED)")
            rejects "unresolved token cannot trigger CLI fallback" name (fun () -> accessToken name |> ignore)
        finally
            Environment.SetEnvironmentVariable(name, previous)
    for relative in ["../escape"; "/rooted"; "lib/../../escape"; "C:\\escape"] do
        rejects "zip traversal denied" "unsafe" (fun () -> dropPath fixture relative |> ignore)
finally
    Directory.Delete(fixture, true)

let probe (arguments: string list) (variables: (string * string) list) =
    dotnetOutput ("fsi" :: "build.fsx" :: arguments) variables

let graphPath = Path.Combine(scratch, Guid.NewGuid().ToString("N") + ".json")
try
    let code, output = probe ["--write-info"; graphPath] []
    check ("FAKE graph export: " + output) (code = 0)
    use graph = JsonDocument.Parse(File.ReadAllText graphPath)
    let targets =
        graph.RootElement.GetProperty("targets").EnumerateArray()
        |> Seq.map (fun node -> node.GetProperty("name").GetString(), node) |> Map.ofSeq
    let rec closure name =
        targets[name].GetProperty("hardDependencies").EnumerateArray()
        |> Seq.fold (fun found node -> Set.union found (closure (node.GetProperty("name").GetString()))) (Set.singleton name)
    check "default offline test graph preserved" (closure "test" = set ["clean"; "restore"; "build"; "test"])
    check "check has no build or authentication dependencies" (closure "check" = set ["check"])
    check "CI exact offline graph" (closure "ci" = set ["ci"; "ci-stage"; "ci-package"; "ci-docs"; "ci-test"; "ci-build"; "ci-restore"; "ci-meta"; "ci-preflight"; "check"])
    check "preview shares build once, never CI package/stage" (closure "preview" = set ["preview"; "preview-stage"; "preview-package"; "preview-preflight"; "ci-docs"; "ci-test"; "ci-build"; "ci-restore"; "ci-meta"; "ci-preflight"; "check"])
    check "publish is artifact-only" (closure "publish" = set ["publish"; "publish-check"])
    check "release is artifact-only" (closure "release" = set ["release"; "publish"; "publish-check"])
    for target in ["promote-fetch"; "promote-pack"; "promote-stage"] do
        check "signing steps stand alone" (closure target = set [target])
    for target in ["check-trust"; "preview-integration"; "preview-publish"; "promote-fetch"; "promote-pack"; "promote-stage"; "publish"; "release"] do
        let code, output =
            probe ["--single-target"; "-t"; target]
                ["BUILD_REPOSITORY_NAME", "fork/AAD.fs"; "BUILD_REASON", "Manual"; "BUILD_SOURCEBRANCH", "refs/heads/master"
                 "RELEASE_REQUESTED", "true"; "ARTIFACT_DIRECTORY", Path.Combine(scratch, "never-created")]
        check ("single-target trust guard: " + target) (code <> 0 && output.Contains("master run"))
    let prCode, prOutput =
        probe ["--single-target"; "-t"; "preview-publish"]
            ["BUILD_REPOSITORY_NAME", "Azure/AAD.fs"; "BUILD_REASON", "PullRequest"
             "BUILD_SOURCEBRANCH", "refs/heads/master"; "TF_BUILD", "true"
             "ARTIFACT_DIRECTORY", Path.Combine(scratch, "never-created")]
    check "PR publication cannot reach artifact or token handling" (prCode <> 0 && prOutput.Contains "trusted master run")
    let code, output =
        probe ["--single-target"; "-t"; "promote-fetch"]
            ["BUILD_REPOSITORY_NAME", "Azure/AAD.fs"; "BUILD_REASON", "Manual"; "BUILD_SOURCEBRANCH", "refs/heads/master"
             "PREVIEW_RUN_ID", "0"; "ARTIFACT_DIRECTORY", Path.Combine(scratch, "never-created")]
    check "zero preview id rejected before platform/token/network" (code <> 0 && output.Contains "PREVIEW_RUN_ID")
finally
    File.Delete graphPath

printfn "%d pipeline contracts passed" count
