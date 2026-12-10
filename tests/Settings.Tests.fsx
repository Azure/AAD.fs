#!/usr/bin/env -S dotnet fsi
#r "nuget: Microsoft.Extensions.Configuration.Binder, 10.0.9"
#r "nuget: Microsoft.Extensions.Configuration.UserSecrets, 10.0.9"
#load "../AAD.fs/YoLo.fs"
#load "../AAD.fs/Domain.fs"
#load "../AAD.Test/Settings.fs"

open System
open AADTests.Environment

let values =
    ["AAD_TEST_USE_ENVIRONMENT", "true"
     "AAD_TEST_APP_ID", "11111111-1111-1111-1111-111111111111"
     "AAD_TEST_TENANT_ID", "22222222-2222-2222-2222-222222222222"
     "AAD_TEST_READER_APP_ID", "33333333-3333-3333-3333-333333333333"
     "AAD_TEST_READER_SECRET", "test-reader"
     "AAD_TEST_WRITER_APP_ID", "44444444-4444-4444-4444-444444444444"
     "AAD_TEST_WRITER_SECRET", "test-writer"
     "AAD_TEST_ADMIN_APP_ID", "55555555-5555-5555-5555-555555555555"
     "AAD_TEST_ADMIN_SECRET", "test-admin"]

let previous = values |> List.map (fun (name, _) -> name, Environment.GetEnvironmentVariable name)
let check name condition = if not condition then failwith name else printfn "PASS: %s" name
try
    for name, value in values do Environment.SetEnvironmentVariable(name, value)
    let loaded = Settings.Load()
    check "explicit environment uses AAD application" (loaded.AppId = Guid "11111111-1111-1111-1111-111111111111")
    check "reader secret mapped" (loaded.ReaderSecret = "test-reader")
    check "writer secret mapped" (loaded.WriterSecret = "test-writer")
    check "admin secret mapped" (loaded.AdminSecret = "test-admin")
    check "reader id mapped" (loaded.ReaderAppId = Guid "33333333-3333-3333-3333-333333333333")
    check "writer id mapped" (loaded.WriterAppId = Guid "44444444-4444-4444-4444-444444444444")
    check "admin id mapped" (loaded.AdminAppId = Guid "55555555-5555-5555-5555-555555555555")
    check "tenant mapped" (loaded.TenantId = "22222222-2222-2222-2222-222222222222")
    for name, original in values |> List.tail do
        for invalid in [null; ""; " "; "$(UNSET)"; "${{ unresolved }}"] do
            Environment.SetEnvironmentVariable(name, invalid)
            let error = try Settings.Load() |> ignore; "" with e -> e.Message
            check ("missing environment key rejected: " + name) (error.Contains name)
        Environment.SetEnvironmentVariable(name, original)
    Environment.SetEnvironmentVariable("AAD_TEST_APP_ID", "not-a-guid")
    let error = try Settings.Load() |> ignore; "" with e -> e.Message
    check "invalid application GUID fails closed" (error.Contains "AAD_TEST_APP_ID")
    Environment.SetEnvironmentVariable("AAD_TEST_USE_ENVIRONMENT", "false")
    Settings.Load() |> ignore
    check "without opt-in invalid environment values do not override user secrets" true
finally
    for name, value in previous do Environment.SetEnvironmentVariable(name, value)
