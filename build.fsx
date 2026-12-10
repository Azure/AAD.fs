#!/usr/bin/env -S dotnet fsi
#r "nuget: Fake.Core.Target, 6.2.0"
#r "nuget: Fake.DotNet.Cli, 6.2.0"
#r "nuget: Fake.IO.FileSystem, 6.2.0"
#r "nuget: Fake.Core.ReleaseNotes, 6.2.0"
#r "nuget: Fake.Tools.Git, 6.2.0"
#r "nuget: MSBuild.StructuredLogger, 2.2.291"

open Fake.Core
open Fake.Core.TargetOperators
open Fake.DotNet
open Fake.IO
open Fake.IO.Globbing.Operators
open Fake.Tools
open System
open System.Text.RegularExpressions

let gitName = "AAD.fs"
let gitOwner = "Azure"
let gitHome = sprintf "https://github.com/%s" gitOwner
let gitIO = sprintf "https://%s.github.io/%s" gitOwner gitName
let gitRepo = sprintf "git@github.com:%s/%s.git" gitOwner gitName
let gitContent = sprintf "https://raw.githubusercontent.com/%s/%s" gitOwner gitName

let release = ReleaseNotes.load "RELEASE_NOTES.md"
let ver =
    match Environment.environVarOrNone "BUILD_NUMBER" with
    | Some n -> { release.SemVer with Patch = uint32 n; Original = None }
    | _ -> SemVer.parse "0.0.0"

let root = System.IO.Path.GetFullPath __SOURCE_DIRECTORY__
let isEntryPoint =
    System.IO.Path.GetFullPath fsi.CommandLineArgs[0] = System.IO.Path.Combine(root, __SOURCE_FILE__)
(if isEntryPoint then fsi.CommandLineArgs |> Array.skip 1 else [||])
|> Array.toList
|> Context.FakeExecutionContext.Create false __SOURCE_FILE__
|> Context.RuntimeContext.Fake
|> Context.setExecutionContext

[<AutoOpen>]
module Shell =
    let sh cmd args cwd parse = 
        CreateProcess.fromRawCommandLine cmd args
        |> CreateProcess.withWorkingDirectory cwd
        |> CreateProcess.redirectOutput
        |> CreateProcess.ensureExitCode
        |> CreateProcess.map parse
        |> Proc.run
    let private azCommand =
        if OperatingSystem.IsWindows() then "cmd.exe" else "az"
    let private azArgs args =
        if OperatingSystem.IsWindows() then $"/c az.cmd {args}" else args
    let az arg = sh azCommand (azArgs arg)
    let aza args cwd parse =
        async { return az args cwd parse }
    let parsePlain r = String.trimChars [|' '; '\n'|] r.Result.Output
    let mapOfTsv s = 
        Regex.Matches(s, @"(\w+)\s+([-\w]+)\s*")
        |> Seq.cast<Match>
        |> Seq.map (fun m -> m.Groups.[1].Value,m.Groups.[2].Value)
        |> Map.ofSeq

module Async =
    let map cont a =
        async {
            let! a' = a
            return! cont a'
        }

module Graph =
    let assign roleId principalId appObjId tenantId = 
        let body = sprintf """{\"id\":\"%s\",\"principalId\":\"%s\",\"resourceId\":\"%s\"}"""
                           roleId
                           principalId
                           appObjId
        let args = 
           sprintf "rest --method post --uri \"https://graph.windows.net/%s/servicePrincipals/%s/appRoleAssignments?api-version=1.6\" --body \"%s\" --headers \"Content-type=application/json\""
                    tenantId
                    principalId
                    body
        az args "." ignore

module Secret =
    let set name value =
        sh "dotnet" (sprintf "user-secrets set \"%s\" \"%s\"" name value) "AAD.Test" ignore
    let private parseList r =
        Regex.Matches(r.Result.Output, @"(\w+)\s+=\s+([-\w]+)\n*")
        |> Seq.cast<Match>
        |> Seq.map (fun m -> m.Groups.[1].Value,m.Groups.[2].Value)
    let list project =
        sh "dotnet" "user-secrets list" project parseList

let packages =
    ["AAD.fs"
     "AAD.fs.tasks"
     "AAD.Suave"
     "AAD.Giraffe"]

module Pipeline =
    open System.Diagnostics
    open System.Globalization
    open System.IO
    open System.IO.Compression
    open System.Net
    open System.Net.Http
    open System.Net.Http.Headers
    open System.Security.Cryptography
    open System.Reflection.Metadata
    open System.Reflection.PortableExecutable
    open System.Text
    open System.Text.Json
    open System.Xml.Linq

    let testProjects = ["AAD.Test"; "AAD.tasks.Test"]
    let frameworks = ["net8.0"; "net10.0"]
    let nugetConfig = Path.Combine(root, "NuGet.config")
    let solution = Path.Combine(root, "AAD.fs.sln")
    let integrationTask = "Test the packaged binaries with the dedicated Entra applications"
    let publishTask = "Publish the tested previews to the preview feed"

    let required name =
        match System.Environment.GetEnvironmentVariable name with
        | value when String.IsNullOrWhiteSpace value || value.Contains("$(")
                     || value.Contains("${{") || value.Contains("$[") ->
            invalidOp (sprintf "Configure %s before running this operation." name)
        | value -> value

    let unsigned name (value: string) =
        match UInt32.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture) with
        | true, number -> number
        | _ -> invalidOp (sprintf "%s must be an unsigned integer." name)

    let releaseHeading notes =
        let heading = Regex.Match(notes, @"(?m)^### ([0-9]+)\.([0-9]+)\.[0-9]+([-\+][^\s]+)?\s*$")
        if not heading.Success then invalidOp "No release version in RELEASE_NOTES.md."
        heading.Groups[1].Value, heading.Groups[2].Value, heading.Groups[3].Value

    let packageVersion buildId offset notes =
        let number = unsigned "BUILD_BUILDID" buildId
        if number = 0u then invalidOp "BUILD_BUILDID must be positive."
        let patch = uint64 number + uint64 (unsigned "PACKAGE_PATCH_OFFSET" offset)
        if patch > 65534UL then invalidOp "Package patch exceeds the 65534 assembly version limit."
        let major, minor, suffix = releaseHeading notes
        sprintf "%s.%s.%d%s" major minor patch suffix

    let releaseVersion buildId offset notes =
        match releaseHeading notes with
        | _, _, "" -> packageVersion buildId offset notes
        | _ -> invalidOp "Preview requires a numeric X.Y.Z release heading."

    let previewOf (version: string) = version + "-preview"
    let stripPreview (version: string) =
        if isNull version || not (Regex.IsMatch(version, @"^[0-9]+\.[0-9]+\.[0-9]+-preview\z")) then
            invalidOp "Expected X.Y.N-preview."
        version.Substring(0, version.Length - "-preview".Length)

    let isPipeline () =
        String.Equals(System.Environment.GetEnvironmentVariable "TF_BUILD", "true", StringComparison.OrdinalIgnoreCase)

    let environment name =
        match System.Environment.GetEnvironmentVariable name with
        | null | "" -> None
        | value -> Some value

    let buildVersion pipeline buildId offset localBuildNumber notes =
        match pipeline, buildId, offset, localBuildNumber with
        | _, Some build, Some addition, _ -> packageVersion build addition notes
        | true, None, _, _ -> invalidOp "Configure BUILD_BUILDID before running CI."
        | true, _, None, _ -> invalidOp "Configure PACKAGE_PATCH_OFFSET before running CI."
        | false, None, None, None -> "0.0.0"
        | false, None, None, Some build ->
            let patch = unsigned "BUILD_NUMBER" build
            if patch > 65534u then invalidOp "BUILD_NUMBER exceeds the 65534 assembly version limit."
            let major, minor, suffix = releaseHeading notes
            sprintf "%s.%s.%d%s" major minor patch suffix
        | false, _, _, _ -> invalidOp "Configure BUILD_BUILDID and PACKAGE_PATCH_OFFSET together."

    let currentVersion () =
        File.ReadAllText(Path.Combine(root, "RELEASE_NOTES.md"))
        |> buildVersion (isPipeline ()) (environment "BUILD_BUILDID")
            (environment "PACKAGE_PATCH_OFFSET") (environment "BUILD_NUMBER")

    let currentReleaseVersion () =
        File.ReadAllText(Path.Combine(root, "RELEASE_NOTES.md"))
        |> releaseVersion (required "BUILD_BUILDID") (required "PACKAGE_PATCH_OFFSET")

    let artifactDirectory () =
        match environment "ARTIFACT_DIRECTORY", isPipeline () with
        | None, false -> Path.Combine(root, "nugets/pipeline-drop")
        | _ -> required "ARTIFACT_DIRECTORY" |> Path.GetFullPath
    let assertCheckDirectory path =
        let directory = Path.GetFullPath path
        if directory = root || directory.StartsWith(root + string Path.DirectorySeparatorChar, StringComparison.Ordinal) then
            invalidOp "CHECK_DIRECTORY must be outside the repository."
        directory

    let withCheckDirectory action =
        match environment "CHECK_DIRECTORY", isPipeline () with
        | None, false ->
            let directory = Directory.CreateTempSubdirectory("aad-check-").FullName
            try action directory
            finally Directory.Delete(directory, true)
        | _ -> required "CHECK_DIRECTORY" |> assertCheckDirectory |> action
    let signingDirectory artifact = Path.TrimEndingDirectorySeparator(artifact: string) + ".signing"
    let previewDirectory artifact = Path.TrimEndingDirectorySeparator(artifact: string) + ".preview"
    let createdDirectory path = Directory.CreateDirectory(path).FullName

    let runTimed (timeout: TimeSpan) directory program arguments =
        let start = ProcessStartInfo(program, WorkingDirectory = directory, UseShellExecute = false)
        arguments |> List.iter start.ArgumentList.Add
        use child = Process.Start start
        if not (child.WaitForExit(int timeout.TotalMilliseconds)) then
            child.Kill(true)
            child.WaitForExit()
            invalidOp (sprintf "%s exceeded its %.0f-second timeout." program timeout.TotalSeconds)
        child.WaitForExit()
        if child.ExitCode <> 0 then invalidOp (sprintf "%s failed with exit code %d." program child.ExitCode)

    let run directory program arguments = runTimed (TimeSpan.FromMinutes 20.) directory program arguments
    let dotnet directory arguments = run directory "dotnet" arguments

    let aspNetDirectory () =
        let shared =
            Path.GetFullPath(Path.Combine(System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory(), "..", ".."))
        let framework = Path.Combine(shared, "Microsoft.AspNetCore.App")
        let candidates =
            if not (Directory.Exists framework) then [] else
            Directory.GetDirectories framework
            |> Array.choose (fun path ->
                match Version.TryParse(Path.GetFileName path) with
                | true, version when version.Major = System.Environment.Version.Major -> Some (version, path)
                | _ -> None)
            |> Array.toList
        match candidates |> List.sortByDescending fst with
        | (_, path) :: _ -> path
        | [] -> invalidOp "Documentation requires the SDK-matching preinstalled Microsoft.AspNetCore.App shared framework."

    let stageDocumentationReferences configuration =
        let framework = aspNetDirectory ()
        let destination = Directory.CreateDirectory(Path.Combine(root, ".fsdocs/references")).FullName
        let testOutput = Path.Combine(root, "AAD.tasks.Test/bin", configuration, "net10.0")
        for file in Directory.GetFiles(testOutput, "*.dll") do
            File.Copy(file, Path.Combine(destination, Path.GetFileName file), true)
        for name in ["Microsoft.AspNetCore.Http.Abstractions"; "Microsoft.AspNetCore.Http.Features"; "Microsoft.AspNetCore.Http"] do
            File.Copy(Path.Combine(framework, name + ".dll"), Path.Combine(destination, name + ".dll"), true)

    // AzureCLI@2 supplies an isolated login. Never echo token output or failed az diagnostics.
    let accessToken name =
        match System.Environment.GetEnvironmentVariable name with
        | value when not (String.IsNullOrWhiteSpace value) -> required name
        | _ ->
            let program, prefix =
                if OperatingSystem.IsWindows() then "cmd.exe", ["/c"; "az.cmd"] else "az", []
            let start = ProcessStartInfo(program, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true)
            (prefix @ ["account"; "get-access-token"; "--resource"; "499b84ac-1321-427f-aa17-267ca6975798"
                       "--query"; "accessToken"; "--output"; "tsv"; "--only-show-errors"])
            |> List.iter start.ArgumentList.Add
            let output = StringBuilder()
            use child = new Process(StartInfo = start)
            child.OutputDataReceived.Add(fun e -> if not (isNull e.Data) then output.Append e.Data |> ignore)
            child.ErrorDataReceived.Add(ignore)
            child.Start() |> ignore
            child.BeginOutputReadLine()
            child.BeginErrorReadLine()
            child.WaitForExit()
            let token = output.ToString().Trim()
            if child.ExitCode <> 0 || String.IsNullOrWhiteSpace token then
                invalidOp (sprintf "Configure %s or a preauthenticated AzureCLI task." name)
            token

    let canTest repository reason branch =
        repository = "Azure/AAD.fs"
        && List.contains reason ["IndividualCI"; "BatchedCI"; "Manual"]
        && branch = "refs/heads/master"
    let canPromote repository reason branch = canTest repository reason branch && reason = "Manual"
    let canRelease repository reason branch requested =
        canPromote repository reason branch && String.Equals(requested, "true", StringComparison.OrdinalIgnoreCase)

    let assertTrusted () =
        if not (canTest (required "BUILD_REPOSITORY_NAME") (required "BUILD_REASON") (required "BUILD_SOURCEBRANCH")) then
            invalidOp "Preview integration and publication require a trusted master run."
        run root "git" ["merge-base"; "--is-ancestor"; "HEAD"; "origin/master"]

    let assertPromotion () =
        if not (canPromote (required "BUILD_REPOSITORY_NAME") (required "BUILD_REASON") (required "BUILD_SOURCEBRANCH")) then
            invalidOp "Promotion requires a trusted manual master run."

    let assertRelease () =
        if not (canRelease (required "BUILD_REPOSITORY_NAME") (required "BUILD_REASON")
                    (required "BUILD_SOURCEBRANCH") (required "RELEASE_REQUESTED")) then
            invalidOp "Publishing requires explicit opt-in on a manual master run."

    let hashBytes (bytes: byte[]) = SHA256.HashData bytes |> Convert.ToHexString
    let packageHash path =
        use stream = File.OpenRead path
        SHA256.HashData stream |> Convert.ToHexString

    // Authenticode may change only these three PE regions. CLR metadata, public keys,
    // strong-name signatures, resources, code, sections and overlays remain significant.
    let authenticodePayload (content: byte[]) =
        use stream = new MemoryStream(content, false)
        use pe = new PEReader(stream)
        if not pe.HasMetadata || isNull pe.PEHeaders.CorHeader then
            invalidOp "Signing payload must be a managed PE image."
        let optionalStart = BitConverter.ToInt32(content, 0x3c) + 24
        let header = pe.PEHeaders.PEHeader
        let directoryStart = optionalStart + (if header.Magic = PEMagic.PE32Plus then 112 else 96)
        let certificateSlot = directoryStart + 32
        let certificate = header.CertificateTableDirectory
        let offset, size = certificate.RelativeVirtualAddress, certificate.Size
        let sectionEnd =
            pe.PEHeaders.SectionHeaders
            |> Seq.map (fun section -> int64 section.PointerToRawData + int64 section.SizeOfRawData)
            |> Seq.max
        let length =
            if offset = 0 && size = 0 then content.Length
            elif offset % 8 <> 0 || size < 8 || int64 offset < sectionEnd
                 || int64 offset + int64 size <> int64 content.Length then
                invalidOp "Signing payload has an invalid or nonterminal PE certificate table."
            else
                let rec certificates position =
                    if position = content.Length then ()
                    elif position > content.Length - 8 then invalidOp "Signing payload has a truncated certificate."
                    else
                        let length = BitConverter.ToUInt32(content, position)
                        if length < 8u || uint64 position + uint64 length > uint64 content.Length then
                            invalidOp "Signing payload has an invalid certificate length."
                        let next = int64 position + ((int64 length + 7L) &&& ~~~7L)
                        if next > int64 content.Length then invalidOp "Signing payload has invalid certificate alignment."
                        certificates (int next)
                certificates offset
                offset
        let payload = content[..length - 1]
        Array.Clear(payload, optionalStart + 64, 4)
        Array.Clear(payload, certificateSlot, 8)
        payload

    let assertSignedPayload original signed =
        if authenticodePayload original <> authenticodePayload signed then
            invalidOp "Signed DLL payload differs from the tested preview, including its strong-name identity."
    let inspect path action =
        use zip = ZipFile.OpenRead path
        action zip
    let entryBytes (entry: ZipArchiveEntry) =
        if isNull entry then invalidOp "Required package entry is missing."
        use source = entry.Open()
        use buffer = new MemoryStream()
        source.CopyTo buffer
        buffer.ToArray()

    let assertUniqueEntries (zip: ZipArchive) =
        let names = zip.Entries |> Seq.map (fun entry -> entry.FullName.ToUpperInvariant()) |> Seq.toList
        if names.Length <> (List.distinct names).Length then invalidOp "Archive contains duplicate entries."
    let assertUnsigned (zip: ZipArchive) =
        if not (isNull (zip.GetEntry ".signature.p7s")) then invalidOp "Preview packages must be unsigned."
    let libraryEntries id = frameworks |> List.map (fun tfm -> $"lib/{tfm}/{id}.dll")

    let packageIdentity path =
        inspect path (fun zip ->
            assertUniqueEntries zip
            let manifests = zip.Entries |> Seq.filter (fun entry -> entry.FullName.EndsWith(".nuspec")) |> Seq.toList
            match manifests with
            | [manifest] ->
                use stream = manifest.Open()
                let document = XDocument.Load stream
                let metadata = document.Root.Elements() |> Seq.exactlyOne
                let value name = metadata.Elements() |> Seq.filter (fun node -> node.Name.LocalName = name) |> Seq.exactlyOne |> _.Value
                value "id", value "version"
            | _ -> invalidOp "Package must have exactly one nuspec.")

    let assertLibraries id path =
        inspect path (fun zip ->
            let actual =
                zip.Entries |> Seq.filter (fun entry -> entry.FullName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                |> Seq.map _.FullName |> Set.ofSeq
            if actual <> Set.ofList (libraryEntries id) then
                invalidOp "Expected exactly the net8.0/net10.0 first-party library set.")

    let packageFiles version directory =
        let expected = packages |> List.map (fun id -> Path.Combine(directory, $"{id}.{version}.nupkg"))
        if not (Directory.Exists directory)
           || Set.ofArray (Directory.GetFiles(directory, "*.nupkg")) <> Set.ofList expected then
            invalidOp "Expected exactly the four packages produced by this run."
        for id, path in List.zip packages expected do
            if packageIdentity path <> (id, version) then invalidOp "Package identity does not match this run."
            assertLibraries id path
        expected

    let assertAssemblyVersion expected path =
        let product = FileVersionInfo.GetVersionInfo(path).ProductVersion
        if String.IsNullOrEmpty product || product.Split('+')[0] <> expected then
            invalidOp "First-party binary version does not match the expected version."

    let jsonOptions = JsonSerializerOptions(JsonSerializerDefaults.Web, WriteIndented = true)
    let writeJson path value = File.WriteAllText(path, JsonSerializer.Serialize(value, jsonOptions))
    let readJson<'T> path = JsonSerializer.Deserialize<'T>(File.ReadAllText path, jsonOptions)
    let hashes directory =
        Directory.GetFiles(directory, "*", SearchOption.AllDirectories)
        |> Seq.map (fun path -> Path.GetRelativePath(directory, path).Replace('\\', '/'), packageHash path)
        |> Map.ofSeq
    let packageHashes version artifact =
        packageFiles version (Path.Combine(artifact, "nuget"))
        |> List.map (fun path -> Path.GetFileName path, packageHash path) |> Map.ofList
    let assertPackageSeal version artifact =
        if packageHashes version artifact <> readJson<Map<string, string>> (Path.Combine(artifact, "packages.json")) then
            invalidOp "Package hashes differ from the build artifact."

    let assertResults projects directory =
        if not (Directory.Exists directory) then invalidOp "Missing test results."
        let expected = projects |> List.map (fun project -> Path.Combine(directory, project + ".trx")) |> Set.ofList
        if Set.ofArray (Directory.GetFiles(directory, "*.trx")) <> expected then invalidOp "Expected test results for both projects."
        for path in expected do
            let document = XDocument.Load path
            let counters = document.Descendants() |> Seq.filter (fun e -> e.Name.LocalName = "Counters") |> Seq.exactlyOne
            let count name = counters.Attribute(XName.Get name).Value |> Int32.Parse
            let total = count "total"
            if total <= 0 || count "executed" <> total || count "passed" <> total || count "failed" <> 0 then
                invalidOp "Tests must execute and pass every test."

    let copyTree source destination =
        if Directory.Exists destination then invalidOp "Staging destination must not already exist."
        for file in Directory.GetFiles(source, "*", SearchOption.AllDirectories) do
            let target = Path.Combine(destination, Path.GetRelativePath(source, file))
            Directory.CreateDirectory(Path.GetDirectoryName target) |> ignore
            File.Copy(file, target, false)

    let stageReleaseTools artifact =
        for relative in ["build.fsx"; "global.json"; "NuGet.config"; "RELEASE_NOTES.md"] do
            File.Copy(Path.Combine(root, relative), Path.Combine(artifact, relative), true)

    let assertTestLibraries artifact version =
        let links = ["AAD.fs", "AAD.Test"; "AAD.Suave", "AAD.Test"; "AAD.fs.tasks", "AAD.tasks.Test"; "AAD.Giraffe", "AAD.tasks.Test"]
        for id, project in links do
            let library = Path.Combine(artifact, "tests", project, id + ".dll")
            assertAssemblyVersion version library
            let package = Path.Combine(artifact, "nuget", $"{id}.{previewOf version}.nupkg")
            let packaged = inspect package (fun zip -> zip.GetEntry($"lib/net10.0/{id}.dll") |> entryBytes |> hashBytes)
            if packaged <> packageHash library then invalidOp "Packaged library differs from the integration test library."

    let stageArtifact version artifact =
        packageFiles version (Path.Combine(artifact, "nuget")) |> ignore
        for project in testProjects do
            copyTree (Path.Combine(root, project, "bin/Release/net10.0/publish")) (Path.Combine(artifact, "tests", project))
        assertResults testProjects (Path.Combine(artifact, "results/offline"))
        writeJson (Path.Combine(artifact, "packages.json")) (packageHashes version artifact)
        writeJson (Path.Combine(artifact, "tests.json")) (hashes (Path.Combine(artifact, "tests")))
        writeJson (Path.Combine(artifact, "offline.json")) (hashes (Path.Combine(artifact, "results/offline")))
        stageReleaseTools artifact

    let verifyPreviewArtifact version artifact =
        assertPackageSeal (previewOf version) artifact
        if hashes (Path.Combine(artifact, "tests")) <> readJson<Map<string, string>> (Path.Combine(artifact, "tests.json")) then
            invalidOp "Test binaries differ from the build artifact."
        if hashes (Path.Combine(artifact, "results/offline")) <> readJson<Map<string, string>> (Path.Combine(artifact, "offline.json")) then
            invalidOp "Offline test evidence differs from the build artifact."
        assertResults testProjects (Path.Combine(artifact, "results/offline"))
        for path in packageFiles (previewOf version) (Path.Combine(artifact, "nuget")) do inspect path assertUnsigned
        assertTestLibraries artifact version

    let packLibraries properties artifact =
        for id in packages do
            dotnet root (["pack"; Path.Combine(root, id, id + ".fsproj"); "-c"; "Release"; "--no-build"; "--no-restore"
                          "--output"; Path.Combine(artifact, "nuget")] @ properties)

    let writeMetadata () =
        let document = XDocument.Parse(
            "<Project><Import Project=\"common.props\"/><PropertyGroup/></Project>")
        let group = document.Root.Element(XName.Get "PropertyGroup")
        let values =
            ["Version", currentVersion (); "Authors", "Eugene Tolmachev"; "Copyright", "(c) Microsoft Corporation. All rights reserved."
             "PackageProjectUrl", gitIO; "RepositoryUrl", gitHome + "/" + gitName; "PackageLicense", "MIT"
             "PackageReleaseNotes", List.head release.Notes; "PackageTags", "suave;giraffe;fsharp"
             "PackageIconUrl", gitContent + "/master/docs/img/logo.png"
             "FsDocsLogoSource", gitContent + "/master/docs/img/logo.png"
             "FsDocsLicenseLink", gitHome + "/" + gitName + "/blob/master/LICENSE"
             "FsDocsReleaseNotesLink", gitHome + "/" + gitName + "/blob/master/RELEASE_NOTES.md"
             "FsDocsNavbarPosition", "fixed-right"; "FsDocsWarnOnMissingDocs", "true"; "FsDocsTheme", "default"]
        for name, value in values do group.Add(XElement(XName.Get name, value))
        document.Save(Path.Combine(root, "Directory.Build.props"))

    let offlineTests artifact =
        let results = Path.Combine(artifact, "results/offline")
        if Directory.Exists results then Directory.Delete(results, true)
        for project in testProjects do
            dotnet root ["test"; Path.Combine(root, project, project + ".fsproj"); "-c"; "Release"; "--no-build"; "--no-restore"
                         "--filter"; "(Category!=integration & Category!=interactive)"
                         "--logger"; $"trx;LogFileName={project}.trx"; "--results-directory"; results]
        assertResults testProjects results

    let assertIntegrationSettings () =
        if required "AAD_TEST_USE_ENVIRONMENT" <> "true" then invalidOp "AAD_TEST_USE_ENVIRONMENT must be true."
        for name in ["APP_ID"; "TENANT_ID"; "READER_APP_ID"; "READER_SECRET"; "WRITER_APP_ID"; "WRITER_SECRET"; "ADMIN_APP_ID"; "ADMIN_SECRET"] do
            required ("AAD_TEST_" + name) |> ignore

    let testPreview version artifact =
        verifyPreviewArtifact version artifact
        assertIntegrationSettings ()
        let results = Path.Combine(artifact, "results/integration")
        if Directory.Exists results then Directory.Delete(results, true)
        for project in testProjects do
            let directory = Path.Combine(artifact, "tests", project)
            runTimed (TimeSpan.FromMinutes 10.) directory "dotnet"
                ["vstest"; project + ".dll"; "--TestCaseFilter:Category=integration"
                 $"--logger:trx;LogFileName={project}.trx"; $"--ResultsDirectory:{results}"]
        assertResults testProjects results
        writeJson (Path.Combine(artifact, "integration.json")) (hashes results)

    let previewFeed value =
        if isNull value || not (Regex.IsMatch(value, @"^https://pkgs\.dev\.azure\.com/avs-oss/([A-Za-z0-9._-]+/)?_packaging/[A-Za-z0-9._-]+/nuget/v3/index\.json\z")) then
            invalidOp "PREVIEW_FEED must be an avs-oss Azure Artifacts NuGet v3 feed."
        value

    let withFeedConfig feed token action =
        let directory = Directory.CreateTempSubdirectory("aad-feed-").FullName
        try
            let add (key: string) (value: string) =
                XElement(XName.Get "add", XAttribute(XName.Get "key", key), XAttribute(XName.Get "value", value))
            let config = Path.Combine(directory, "NuGet.config")
            let xml =
                XElement(XName.Get "configuration",
                    XElement(XName.Get "packageSources", XElement(XName.Get "clear"), add "preview" feed),
                    XElement(XName.Get "packageSourceCredentials",
                        XElement(XName.Get "preview", add "Username" "avs-oss", add "ClearTextPassword" token)))
            File.WriteAllText(config, xml.ToString())
            if not (OperatingSystem.IsWindows()) then File.SetUnixFileMode(config, UnixFileMode.UserRead ||| UnixFileMode.UserWrite)
            action config
        finally
            Directory.Delete(directory, true)

    let publishPreview version artifact =
        verifyPreviewArtifact version artifact
        assertResults testProjects (Path.Combine(artifact, "results/integration"))
        if hashes (Path.Combine(artifact, "results/integration")) <> readJson<Map<string, string>> (Path.Combine(artifact, "integration.json")) then
            invalidOp "Integration evidence changed."
        let feed = required "PREVIEW_FEED" |> previewFeed
        let token = accessToken "PREVIEW_FEED_TOKEN"
        withFeedConfig feed token (fun config ->
            for package in packageFiles (previewOf version) (Path.Combine(artifact, "nuget")) do
                dotnet root ["nuget"; "push"; package; "--source"; "preview"; "--api-key"; "az"; "--configfile"; config])

    let jsonText names (element: JsonElement) =
        let value = names |> List.fold (fun (node: JsonElement) name -> node.GetProperty(name: string)) element
        value.GetString()
    let sameText expected actual = String.Equals(expected, actual, StringComparison.OrdinalIgnoreCase)
    let previewRunId value =
        let runId = unsigned "PREVIEW_RUN_ID" value
        if runId = 0u then invalidOp "PREVIEW_RUN_ID must identify an AAD.fs-Preview run."
        runId

    let previewRunCommit runId json =
        use document = JsonDocument.Parse(json: string)
        let node = document.RootElement
        try
            let checks =
                [ ["status"], sameText "completed"
                  ["result"], sameText "succeeded"
                  ["definition"; "name"], (=) "AAD.fs-Preview"
                  ["repository"; "id"], (=) "Azure/AAD.fs"
                  ["repository"; "type"], sameText "GitHub"
                  ["sourceBranch"], (=) "refs/heads/master"
                  ["reason"], (fun reason -> ["IndividualCI"; "BatchedCI"; "Manual"] |> List.exists (fun expected -> sameText expected reason)) ]
            if node.GetProperty("id").GetUInt32() <> runId
               || checks |> List.exists (fun (path, accepted) -> not (accepted (jsonText path node))) then
                invalidOp "Preview run is not a trusted successful master preview."
            let commit = jsonText ["sourceVersion"] node
            if not (Regex.IsMatch(commit, @"^[0-9a-f]{40}\z")) then invalidOp "Preview run has no source commit."
            commit
        with :? Collections.Generic.KeyNotFoundException -> invalidOp "Preview run is missing provenance."

    let assertPreviewTimeline runId json =
        use document = JsonDocument.Parse(json: string)
        let records = document.RootElement.GetProperty("records").EnumerateArray() |> Seq.toList
        let text name (node: JsonElement) =
            match node.TryGetProperty(name: string) with true, value -> value.GetString() | _ -> ""
        let succeeded label predicate =
            match records |> List.filter predicate with
            | [record] when sameText "completed" (text "state" record) && sameText "succeeded" (text "result" record) -> record
            | _ -> invalidOp (sprintf "Preview run %d timeline does not prove %s succeeded." runId label)
        for stage in ["build"; "integration"] do
            succeeded stage (fun record -> sameText "Stage" (text "type" record) && sameText stage (text "identifier" record)) |> ignore
        let job = succeeded "integration job" (fun record -> sameText "Job" (text "type" record) && sameText "integration.integration.__default" (text "identifier" record))
        for task in [integrationTask; publishTask] do
            let record = succeeded task (fun record -> sameText "Task" (text "type" record) && text "name" record = task)
            if text "parentId" record <> text "id" job then invalidOp "Preview timeline task is outside integration job."

    let dropPath target (relative: string) =
        let path = Path.GetFullPath(Path.Combine(target, relative))
        if Path.IsPathRooted relative || relative.Contains ':' || Array.contains ".." (relative.Split([|'/'; '\\'|]))
           || not (path.StartsWith(target + string Path.DirectorySeparatorChar, StringComparison.Ordinal)) then
            invalidOp "Preview drop contains an unsafe path."
        path

    let extractDrop destination (source: Stream) =
        use zip = new ZipArchive(source, ZipArchiveMode.Read)
        assertUniqueEntries zip
        let prefix = if zip.Entries |> Seq.forall (fun entry -> entry.FullName.StartsWith("drop/")) then "drop/" else ""
        let target = Path.GetFullPath destination
        for entry in zip.Entries |> Seq.filter (fun entry -> entry.FullName <> prefix) do
            let path = dropPath target (entry.FullName.Substring prefix.Length)
            if entry.FullName.EndsWith "/" then Directory.CreateDirectory path |> ignore
            else
                Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
                entry.ExtractToFile(path, false)

    type Promotion =
        { PreviewRunId: uint32
          SourceVersion: string
          PreviewVersion: string
          Version: string
          PackageHashes: Map<string, string>
          TestHashes: Map<string, string>
          EvidenceHashes: Map<string, string>
          LibraryPayloadHashes: Map<string, string> }

    let writePromotion artifact promotion = writeJson (Path.Combine(artifact, "promotion.json")) promotion
    let readPromotion artifact =
        let promotion = readJson<Promotion> (Path.Combine(artifact, "promotion.json"))
        if isNull (box promotion.PackageHashes) || promotion.PackageHashes.Count <> 4
           || isNull (box promotion.TestHashes) || promotion.TestHashes.IsEmpty
           || isNull (box promotion.EvidenceHashes) || promotion.EvidenceHashes.Count <> 4
           || isNull (box promotion.LibraryPayloadHashes) || promotion.LibraryPayloadHashes.Count <> 8 then
            invalidOp "Promotion is missing package and test evidence."
        previewRunId (string promotion.PreviewRunId) |> ignore
        if stripPreview promotion.PreviewVersion <> promotion.Version
           || not (Regex.IsMatch(promotion.SourceVersion, @"^[0-9a-f]{40}\z")) then invalidOp "Invalid promotion provenance."
        let expectedPackages = packages |> List.map (fun id -> $"{id}.{promotion.PreviewVersion}.nupkg") |> Set.ofList
        if (promotion.PackageHashes |> Map.keys |> Set.ofSeq) <> expectedPackages then invalidOp "Promotion package evidence is incomplete."
        let expectedLibraries =
            packages |> List.collect (fun id -> libraryEntries id |> List.map (fun entry -> id + "/" + entry)) |> Set.ofList
        if (promotion.LibraryPayloadHashes |> Map.keys |> Set.ofSeq) <> expectedLibraries then
            invalidOp "Promotion library payload evidence is incomplete."
        for kind in ["offline"; "integration"] do
            assertResults testProjects (Path.Combine(artifact, "results", kind))
        if hashes (Path.Combine(artifact, "results")) <> promotion.EvidenceHashes then invalidOp "Promotion test evidence changed."
        promotion

    let fetchPreview (get: Uri -> Stream) runId artifact =
        previewRunId (string runId) |> ignore
        let read uri =
            use stream = get (Uri uri)
            use reader = new StreamReader(stream)
            reader.ReadToEnd()
        let baseUrl = $"https://dev.azure.com/avs-oss/Public/_apis/build/builds/{runId}"
        let commit = previewRunCommit runId (read (baseUrl + "?api-version=7.1"))
        assertPreviewTimeline runId (read (baseUrl + "/timeline?api-version=7.1"))
        use metadata = JsonDocument.Parse(read (baseUrl + "/artifacts?artifactName=drop&api-version=7.1"))
        let node = metadata.RootElement
        if jsonText ["name"] node <> "drop" then invalidOp "Preview artifact is not drop."
        let url = Uri(jsonText ["resource"; "downloadUrl"] node)
        if url.Scheme <> "https" || not url.IsDefaultPort
           || not (url.Host = "dev.azure.com" || url.Host.EndsWith(".artifacts.visualstudio.com", StringComparison.Ordinal)) then
            invalidOp "Preview download URL is not Azure DevOps HTTPS."
        let work = Directory.CreateTempSubdirectory("aad-preview-").FullName
        try
            use source = get url
            extractDrop work source
            let first = Directory.GetFiles(Path.Combine(work, "nuget"), "*.nupkg") |> Array.head
            let _, previewVersion = packageIdentity first
            let version = stripPreview previewVersion
            verifyPreviewArtifact version work
            assertResults testProjects (Path.Combine(work, "results/integration"))
            if hashes (Path.Combine(work, "results/integration")) <> readJson<Map<string, string>> (Path.Combine(work, "integration.json")) then
                invalidOp "Integration evidence changed."
            // Both the authenticated timeline and the post-integration drop must prove success.
            for package in packageFiles previewVersion (Path.Combine(work, "nuget")) do
                let id, _ = packageIdentity package
                inspect package (fun zip ->
                    for entry in libraryEntries id do
                        let destination = Path.Combine(signingDirectory artifact, id, entry)
                        Directory.CreateDirectory(Path.GetDirectoryName destination) |> ignore
                        zip.GetEntry(entry).ExtractToFile(destination, false)
                        assertAssemblyVersion version destination)
                File.Copy(package, Path.Combine(createdDirectory (previewDirectory artifact), Path.GetFileName package), false)
            createdDirectory artifact |> ignore
            copyTree (Path.Combine(work, "results")) (Path.Combine(artifact, "results"))
            let promotion =
                { PreviewRunId = runId; SourceVersion = commit; PreviewVersion = previewVersion; Version = version
                  PackageHashes = packageHashes previewVersion work
                  TestHashes = readJson<Map<string, string>> (Path.Combine(work, "tests.json"))
                  EvidenceHashes = hashes (Path.Combine(artifact, "results"))
                  LibraryPayloadHashes =
                    packages
                    |> List.collect (fun id ->
                        libraryEntries id |> List.map (fun entry ->
                            id + "/" + entry,
                            File.ReadAllBytes(Path.Combine(signingDirectory artifact, id, entry))
                            |> authenticodePayload |> hashBytes))
                    |> Map.ofList }
            writePromotion artifact promotion
            promotion
        finally
            Directory.Delete(work, true)

    let azureDevOps (client: HttpClient) token (uri: Uri) =
        use request = new HttpRequestMessage(HttpMethod.Get, uri)
        request.Headers.Authorization <- AuthenticationHeaderValue("Bearer", token)
        use response = client.Send(request)
        if response.StatusCode <> HttpStatusCode.OK then invalidOp (sprintf "Azure DevOps returned HTTP %d." (int response.StatusCode))
        // Buffer before disposing response; never expose tokens or response bodies to the console.
        use source = response.Content.ReadAsStream()
        let output = new MemoryStream()
        source.CopyTo output
        output.Position <- 0L
        output :> Stream

    module Signing =
        let assertWindows () =
            if not (OperatingSystem.IsWindows()) then invalidOp "Signature verification requires the approved Windows image."
        let verifyBinary path =
            assertWindows ()
            let command =
                sprintf """
$ErrorActionPreference = 'Stop'
Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security')
$signature = Get-AuthenticodeSignature -LiteralPath '%s'
if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
    $null -eq $signature.SignerCertificate -or $null -eq $signature.TimeStamperCertificate) {
    throw 'Expected valid timestamped embedded Authenticode signature.'
}
if (-not $signature.SignerCertificate.Subject.StartsWith('CN=Microsoft Corporation,', [System.StringComparison]::Ordinal)) {
    throw 'Expected external_distribution Microsoft Corporation signer.'
}
                    """ ((path: string).Replace("'", "''"))
            run root "powershell" ["-NoProfile"; "-NonInteractive"; "-Command"; command]
        let verifyPackage path =
            inspect path (fun zip ->
                if isNull (zip.GetEntry ".signature.p7s") then invalidOp "Expected signed NuGet package.")
            dotnet root ["nuget"; "verify"; "--all"; path]

    let assertEmpty paths =
        for path in paths do
            if Directory.Exists path && not (Seq.isEmpty (Directory.EnumerateFileSystemEntries path)) then
                invalidOp "Promotion requires empty artifact, signing and preview directories."

    let promoteFetch artifact =
        assertPromotion ()
        let runId = required "PREVIEW_RUN_ID" |> previewRunId
        Signing.assertWindows ()
        assertEmpty [artifact; signingDirectory artifact; previewDirectory artifact]
        let token = accessToken "AVS_OSS_TOKEN"
        use client = new HttpClient(Timeout = TimeSpan.FromMinutes 10.0)
        fetchPreview (azureDevOps client token) runId artifact |> ignore

    let isCoreProperties (name: string) =
        name.StartsWith("package/services/metadata/core-properties/", StringComparison.Ordinal)
        && name.EndsWith(".psmdcp", StringComparison.Ordinal)

    let promotedMetadata preview version isManifest (content: byte[]) =
        use stream = new MemoryStream(content)
        let document = XDocument.Load(stream, LoadOptions.PreserveWhitespace)
        let versions = document.Descendants() |> Seq.filter (fun node -> node.Name.LocalName = "version") |> Seq.toList
        if (isManifest && versions.Length <> 1) || versions |> List.exists (fun node -> node.Value <> preview) then
            invalidOp "Package metadata does not carry the expected preview version."
        versions |> List.iter (fun node -> node.Value <- version)
        if isManifest then
            for dependency in document.Descendants() |> Seq.filter (fun node -> node.Name.LocalName = "dependency") do
                let id = dependency.Attribute(XName.Get "id")
                if not (isNull id) && List.contains id.Value packages then
                    let value = dependency.Attribute(XName.Get "version")
                    let pattern = @"(?<![0-9A-Za-z.+-])" + Regex.Escape preview + @"(?![0-9A-Za-z.+-])"
                    if isNull value || not (Regex.IsMatch(value.Value, pattern)) then
                        invalidOp "Intra-set dependency has an unexpected version."
                    value.Value <- Regex.Replace(value.Value, pattern, version)
        use output = new MemoryStream()
        document.Save output
        output.ToArray()

    let promotedContent signed preview version (name: string) content =
        match Map.tryFind name signed with
        | Some bytes -> bytes
        | None when name.EndsWith(".nuspec", StringComparison.Ordinal) -> promotedMetadata preview version true content
        | None when isCoreProperties name -> promotedMetadata preview version false content
        | None -> content

    let writePromoted signed preview version source target =
        inspect source (fun input ->
            assertUniqueEntries input
            assertUnsigned input
            use stream = new FileStream(target, FileMode.CreateNew)
            use output = new ZipArchive(stream, ZipArchiveMode.Create)
            for entry in input.Entries do
                let bytes = promotedContent signed preview version entry.FullName (entryBytes entry)
                let copy = output.CreateEntry entry.FullName
                copy.LastWriteTime <- entry.LastWriteTime
                use destination = copy.Open()
                destination.Write bytes)

    let assertPromoted signed preview version source target =
        inspect source (fun before ->
            inspect target (fun after ->
                assertUniqueEntries before
                assertUniqueEntries after
                let names (zip: ZipArchive) = zip.Entries |> Seq.map _.FullName |> Set.ofSeq
                if names before <> Set.remove ".signature.p7s" (names after) then invalidOp "Promoted package entries differ."
                for entry in before.Entries do
                    let expected = promotedContent signed preview version entry.FullName (entryBytes entry)
                    if expected <> entryBytes (after.GetEntry entry.FullName) then
                        invalidOp ("Promoted entry differs: " + entry.FullName)))

    let signedLibraries artifact =
        let directory = signingDirectory artifact
        let expected = packages |> List.collect (fun id -> libraryEntries id |> List.map (fun entry -> Path.Combine(directory, id, entry)))
        if not (Directory.Exists directory)
           || Set.ofArray (Directory.GetFiles(directory, "*", SearchOption.AllDirectories)) <> Set.ofList expected then
            invalidOp "Signing input must contain exactly four packages and two TFMs."
        for path in expected do Signing.verifyBinary path
        expected

    let previewCopies artifact promotion =
        let directory = previewDirectory artifact
        let paths = packageFiles promotion.PreviewVersion directory
        let actual = paths |> List.map (fun path -> Path.GetFileName path, packageHash path) |> Map.ofList
        if actual <> promotion.PackageHashes then invalidOp "Fetched preview packages changed."
        paths

    let signedEntries artifact id =
        libraryEntries id
        |> List.map (fun entry -> entry, File.ReadAllBytes(Path.Combine(signingDirectory artifact, id, entry)))
        |> Map.ofList

    let packPromotion artifact =
        assertPromotion ()
        let promotion = readPromotion artifact
        signedLibraries artifact |> List.iter (assertAssemblyVersion promotion.Version)
        let copies = previewCopies artifact promotion
        let directory = Path.Combine(artifact, "nuget")
        if Directory.Exists directory then invalidOp "Refusing to repack an existing promotion."
        createdDirectory directory |> ignore
        for path in copies do
            let id, _ = packageIdentity path
            let target = Path.Combine(directory, $"{id}.{promotion.Version}.nupkg")
            let signed = signedEntries artifact id
            inspect path (fun zip ->
                for KeyValue(entry, content) in signed do
                    assertSignedPayload (entryBytes (zip.GetEntry entry)) content)
            writePromoted signed promotion.PreviewVersion promotion.Version path target
            assertPromoted signed promotion.PreviewVersion promotion.Version path target

    let verifyPackagedLibraries version payloadHashes package =
        let id, _ = packageIdentity package
        let work = Directory.CreateTempSubdirectory("aad-signature-").FullName
        try
            inspect package (fun zip ->
                for entry in libraryEntries id do
                    let target = Path.Combine(work, entry)
                    Directory.CreateDirectory(Path.GetDirectoryName target) |> ignore
                    zip.GetEntry(entry).ExtractToFile(target, false)
                    assertAssemblyVersion version target
                    let payloadHash = File.ReadAllBytes target |> authenticodePayload |> hashBytes
                    if Map.tryFind (id + "/" + entry) payloadHashes <> Some payloadHash then
                        invalidOp "Packaged signed DLL payload differs from the tested preview."
                    Signing.verifyBinary target)
        finally
            Directory.Delete(work, true)

    let stagePromotion artifact =
        assertPromotion ()
        let promotion = readPromotion artifact
        if File.Exists(Path.Combine(artifact, "packages.json")) then invalidOp "Refusing to restage a sealed promotion."
        signedLibraries artifact |> ignore
        previewCopies artifact promotion |> ignore
        for path in packageFiles promotion.Version (Path.Combine(artifact, "nuget")) do
            let id, _ = packageIdentity path
            Signing.verifyPackage path
            verifyPackagedLibraries promotion.Version promotion.LibraryPayloadHashes path
            assertPromoted (signedEntries artifact id) promotion.PreviewVersion promotion.Version
                (Path.Combine(previewDirectory artifact, $"{id}.{promotion.PreviewVersion}.nupkg")) path
        writeJson (Path.Combine(artifact, "packages.json")) (packageHashes promotion.Version artifact)
        stageReleaseTools artifact

    let preparePublication artifact =
        assertRelease ()
        let promotion = readPromotion artifact
        assertPackageSeal promotion.Version artifact
        for package in packageFiles promotion.Version (Path.Combine(artifact, "nuget")) do
            Signing.verifyPackage package
            verifyPackagedLibraries promotion.Version promotion.LibraryPayloadHashes package
        printfn "Validated four signed packages for the governed native push task. No packages were pushed."

Target.create "clean" (fun _ ->
    !! "./**/bin"
    ++ "./**/obj"
    ++ "./docs/output"
    |> Seq.iter Shell.cleanDir
)

Target.create "restore" (fun _ ->
    DotNet.restore id "."
)

Target.create "build" (fun _ ->
    let args = sprintf "/p:Version=%s --no-restore" ver.AsString
    DotNet.build (fun a -> a.WithCommon (fun c -> { c with CustomParams = Some args})) "."
)

Target.create "test" (fun _ ->
    let args = "--no-restore --filter \"(Category!=integration & Category!=interactive)\""
    DotNet.test (fun a -> a.WithCommon (fun c -> { c with CustomParams = Some args})) "."
)

Target.create "registerSample" (fun _ ->
    let parseApp =
        parsePlain >> String.split '\n' >> List.filter String.isNotNullOrEmpty >> function
        | [l1;l2] -> l1, mapOfTsv l2 
        | x -> failwithf "Unexpected output:%A" x
    let parseTuple =
        parsePlain >> String.split '\n' >> List.filter String.isNotNullOrEmpty >> function
        | [l1;l2] -> l1, l2
        | x -> failwithf "Unexpected output:%A" x
    let t3 a b c = a,b,c
    let tenantId = az "account show --query tenantId --output tsv" "." parsePlain
    let tenantName = az "rest --uri \"https://graph.microsoft.com/v1.0/organization\" --query \"value[].verifiedDomains[?isDefault] | [0][0].name\" --output tsv" "." parsePlain
    let rnd = Random().Next(1,1000)
    let appName = sprintf "aad-fs-sample%d" rnd
    printfn "Registring: %s" appName

    // resource server app
    let appId,roles =
        az (sprintf "ad app create --display-name %s --app-roles @Roles.json --query \"[appId,appRoles[].[displayName,id][]]\" --output tsv" appName)
            "AAD.Test"
            parseApp
    az (sprintf "ad app update --id %s --identifier-uris \"api://%s\"" appId appId) "." ignore
    let appSPId =
        az (sprintf "ad sp create --id %s --query id --output tsv" appId) "." parsePlain
    // client principals
    let (readerAppId,readerPwd,readerId),(writerAppId,writerPwd,writerId),(adminAppId,adminPwd,adminId) =
        [ sprintf "http://aad-sample-reader%d" rnd
          sprintf "http://aad-sample-writer%d" rnd
          sprintf "http://aad-sample-admin%d" rnd ]
        |> List.map (fun n ->
            aza (sprintf "ad sp create-for-rbac -n  \"%s\" --query \"[appId,password]\" --output tsv" n) "." parseTuple
            |> Async.map (fun (appId,pwd) -> aza (sprintf "ad sp show --id %s --query id --output tsv" appId) "." (parsePlain >> t3 appId pwd)))
        |> Async.Parallel
        |> Async.RunSynchronously
        |> function [|r1; r2; r3|] -> r1, r2, r3 | _ -> failwith "Arity mismatch"
    
    // save the info in the dotnet secrets
    Secret.set "AppId" appId
    Secret.set "ReaderAppId" readerAppId
    Secret.set "ReaderSecret" readerPwd
    Secret.set "WriterAppId" writerAppId
    Secret.set "WriterSecret" writerPwd
    Secret.set "AdminAppId" adminAppId
    Secret.set "AdminSecret" adminPwd
    Secret.set "TenantId" tenantId

    // role assignment
    Graph.assign (roles |> Map.find "Reader") readerId appSPId tenantName 
    Graph.assign (roles |> Map.find "Writer") writerId appSPId tenantName
    Graph.assign (roles |> Map.find "Admin") adminId appSPId tenantName
)

Target.create "unregisterSample" (fun _ ->
    let secrets = Secret.list "AAD.Test" |> Map.ofSeq
    [ secrets.["AppId"] 
      secrets.["AdminAppId"]
      secrets.["ReaderAppId"]
      secrets.["WriterAppId"] ]
    |> List.map (fun id -> aza (sprintf "ad sp delete --id %s" id) "." ignore)
    |> Async.Parallel
    |> Async.RunSynchronously
    |> ignore
)

Target.create "integration" (fun _ ->
    let args = "--no-restore --filter \"Category = integration\""
    DotNet.test (fun a -> a.WithCommon (fun c -> { c with CustomParams = Some args})) "."
)

Target.create "package" (fun _ ->
    let args = sprintf "/p:Version=%s --no-restore" ver.AsString
    packages
    |> List.iter (DotNet.pack (fun a -> a.WithCommon (fun c -> { c with CustomParams = Some args })))
)

Target.create "publish" (fun _ ->
    Pipeline.preparePublication (Pipeline.artifactDirectory ())
)

Target.create "meta" (fun _ ->
    [ "<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\">"
      "<Import Project=\"common.props\" />"
      "<PropertyGroup>"
      sprintf "<PackageProjectUrl>%s</PackageProjectUrl>" gitIO
      "<PackageLicense>MIT</PackageLicense>"
      sprintf "<RepositoryUrl>%s/%s</RepositoryUrl>" gitHome gitName
      sprintf "<PackageReleaseNotes>%s</PackageReleaseNotes>" (List.head release.Notes)
      sprintf "<PackageIconUrl>%s/master/docs/img/logo.png</PackageIconUrl>" gitContent
      "<PackageTags>suave;giraffe;fsharp</PackageTags>"
      sprintf "<Version>%s</Version>" (string ver)
      "<Authors>Eugene Tolmachev</Authors>"
      "<Copyright>(c) Microsoft Corporation. All rights reserved.</Copyright>"
      sprintf "<FsDocsLogoSource>%s/master/docs/img/logo.png</FsDocsLogoSource>" gitContent
      sprintf "<FsDocsLicenseLink>%s/%s/blob/master/LICENSE</FsDocsLicenseLink>" gitHome gitName
      sprintf "<FsDocsReleaseNotesLink>%s/%s/blob/master/RELEASE_NOTES.md</FsDocsReleaseNotesLink>" gitHome gitName
      "<FsDocsNavbarPosition>fixed-right</FsDocsNavbarPosition>"
      "<FsDocsWarnOnMissingDocs>true</FsDocsWarnOnMissingDocs>"
      "<FsDocsTheme>default</FsDocsTheme>"
      "</PropertyGroup>"
      "</Project>"]
    |> File.write false "Directory.Build.props"
)

Target.create "generateDocs" (fun _ ->
   Shell.cleanDir ".fsdocs"
   Pipeline.stageDocumentationReferences "Debug"
   DotNet.exec id "fsdocs" "build --clean" |> ignore
)

Target.create "watchDocs" (fun _ ->
   Shell.cleanDir ".fsdocs"
   Pipeline.stageDocumentationReferences "Debug"
   DotNet.exec id "fsdocs" "watch" |> ignore
)

Target.create "releaseDocs" (fun _ ->
    let tempDocsDir = "tmp/gh-pages"
    Shell.cleanDir tempDocsDir
    Git.Repository.cloneSingleBranch "" gitRepo "gh-pages" tempDocsDir
    Git.Repository.fullClean tempDocsDir
    Shell.copyRecursive "output" tempDocsDir true |> Trace.tracefn "%A"
    Git.Staging.stageAll tempDocsDir
    Git.Commit.exec tempDocsDir (sprintf "Update generated documentation for version %s" release.NugetVersion)
    Git.Branches.push tempDocsDir
)

Target.create "release" (fun _ -> Pipeline.assertRelease ())
Target.create "ci" ignore

Target.create "ci-preflight" (fun _ ->
    Pipeline.artifactDirectory () |> ignore
    match Pipeline.environment "CHECK_DIRECTORY", Pipeline.isPipeline () with
    | None, false -> ()
    | _ -> Pipeline.required "CHECK_DIRECTORY" |> Pipeline.assertCheckDirectory |> ignore
    if not (Pipeline.isPipeline ()) && Pipeline.environment "ARTIFACT_DIRECTORY" = None then
        let artifact = Pipeline.artifactDirectory ()
        if System.IO.Directory.Exists artifact then System.IO.Directory.Delete(artifact, true)
    Pipeline.currentVersion () |> ignore
    if not (System.IO.File.Exists Pipeline.nugetConfig) then invalidOp "NuGet.config is required."
    Pipeline.dotnet root ["--version"])
Target.create "check" (fun _ ->
    Pipeline.withCheckDirectory (fun scratch ->
        Pipeline.dotnet root ["fsi"; System.IO.Path.Combine(root, "tests/Baseline.Tests.fsx")]
        Pipeline.dotnet root ["fsi"; System.IO.Path.Combine(root, "tests/Settings.Tests.fsx")]
        Pipeline.dotnet root ["fsi"; System.IO.Path.Combine(root, "tests/Pipeline.Tests.fsx"); scratch]))
Target.create "ci-meta" (fun _ -> Pipeline.writeMetadata ())
Target.create "ci-restore" (fun _ ->
    Pipeline.dotnet root ["restore"; Pipeline.solution; "--configfile"; Pipeline.nugetConfig]
    Pipeline.dotnet root ["tool"; "restore"; "--configfile"; Pipeline.nugetConfig])
Target.create "ci-build" (fun _ ->
    let version = Pipeline.currentVersion ()
    Pipeline.dotnet root ["build"; Pipeline.solution; "-c"; "Release"; "--no-restore"; $"-p:Version={version}"]
    for project in Pipeline.testProjects do
        Pipeline.dotnet root ["publish"; System.IO.Path.Combine(root, project, project + ".fsproj")
                              "-c"; "Release"; "--no-build"; "--no-restore"; $"-p:Version={version}"])
Target.create "ci-test" (fun _ -> Pipeline.offlineTests (Pipeline.artifactDirectory ()))
Target.create "ci-docs" (fun _ ->
    Shell.cleanDir (System.IO.Path.Combine(root, ".fsdocs"))
    Pipeline.stageDocumentationReferences "Release"
    Pipeline.dotnet root ["fsi"; "--exec"; System.IO.Path.Combine(root, "docs/sample.fsx")]
    Pipeline.dotnet root ["fsdocs"; "build"; "--clean"; "--strict"
                          "--properties"; "Configuration=Release"; "TargetFramework=net10.0"])
Target.create "ci-package" (fun _ -> Pipeline.packLibraries [] (Pipeline.artifactDirectory ()))
Target.create "ci-stage" (fun _ -> Pipeline.stageArtifact (Pipeline.currentVersion ()) (Pipeline.artifactDirectory ()))
Target.create "preview-preflight" (fun _ -> Pipeline.currentReleaseVersion () |> ignore)
Target.create "preview-package" (fun _ ->
    Pipeline.packLibraries [$"-p:PackageVersion={Pipeline.currentReleaseVersion () |> Pipeline.previewOf}"] (Pipeline.artifactDirectory ()))
Target.create "preview-stage" (fun _ ->
    let artifact = Pipeline.artifactDirectory ()
    Pipeline.stageArtifact (Pipeline.currentReleaseVersion () |> Pipeline.previewOf) artifact
    Pipeline.verifyPreviewArtifact (Pipeline.currentReleaseVersion ()) artifact)
Target.create "preview" ignore
Target.create "check-trust" (fun _ -> Pipeline.assertTrusted ())
Target.create "preview-integration" (fun _ ->
    Pipeline.assertTrusted ()
    Pipeline.testPreview (Pipeline.currentReleaseVersion ()) (Pipeline.artifactDirectory ()))
Target.create "preview-publish" (fun _ ->
    Pipeline.assertTrusted ()
    Pipeline.publishPreview (Pipeline.currentReleaseVersion ()) (Pipeline.artifactDirectory ()))
Target.create "promote-fetch" (fun _ -> Pipeline.promoteFetch (Pipeline.artifactDirectory ()))
Target.create "promote-pack" (fun _ -> Pipeline.packPromotion (Pipeline.artifactDirectory ()))
Target.create "promote-stage" (fun _ -> Pipeline.stagePromotion (Pipeline.artifactDirectory ()))
Target.create "publish-check" (fun _ -> Pipeline.assertRelease ())

"clean"
  ==> "restore"
  ==> "build"
  ==> "test"
  ==> "meta"
  ==> "generateDocs"
  ==> "package"

"releaseDocs"
  <== ["test"; "generateDocs" ]

"integration"
  <== [ "test" ]

"release"
  <== [ "publish" ]

"ci-meta" <== ["ci-preflight"; "check"]
"ci-meta"
  ==> "ci-restore"
  ==> "ci-build"
  ==> "ci-test"
  ==> "ci-docs"
  ==> "ci-package"
  ==> "ci-stage"
  ==> "ci"

"preview-preflight" ?=> "ci-preflight" |> ignore
"preview-preflight" ?=> "check" |> ignore
"preview-package" <== ["preview-preflight"; "ci-docs"]
"preview-package" ==> "preview-stage" ==> "preview"
"check-trust" ==> "preview-integration"
"check-trust" ==> "preview-publish"
"publish-check" ==> "publish"

Target.create "graph" (fun parameters ->
    match parameters.Context.Arguments with
    | [] -> Target.listAvailable ()
    | targets -> targets |> List.iter (Target.printDependencyGraph true))

if isEntryPoint then Target.runOrDefaultWithArguments "test"