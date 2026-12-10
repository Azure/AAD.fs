[<AutoOpen>]
module AADTests.Environment
open System
open Microsoft.Extensions.Configuration
open AAD

[<CLIMutable>]
type Settings =
    { AppId: Guid
      ReaderAppId: Guid
      ReaderSecret: string
      WriterAppId: Guid
      WriterSecret: string
      AdminAppId: Guid
      AdminSecret: string
      TenantId: string }
with
    member x.Audience = sprintf "api://%O" x.AppId |> Audience
    member x.Scope = sprintf "api://%O/.default" x.AppId |> Scope
    member x.Authority = sprintf "https://login.microsoftonline.com/%s" x.TenantId |> Uri
    static member Default =
        { AppId = Guid.Empty
          ReaderAppId = Guid.Empty
          ReaderSecret = ""
          WriterAppId = Guid.Empty
          WriterSecret = ""
          AdminAppId = Guid.Empty
          AdminSecret = ""
          TenantId = "" }

    static member Load() =
        if Environment.GetEnvironmentVariable "AAD_TEST_USE_ENVIRONMENT" = "true" then
            let required suffix =
                let name = "AAD_TEST_" + suffix
                let value = Environment.GetEnvironmentVariable name
                if String.IsNullOrWhiteSpace value || value.Contains("$(")
                   || value.Contains("${{") || value.Contains("$[") then
                    invalidOp (sprintf "Configure %s for environment-based integration tests." name)
                value
            let appId suffix =
                let value = required suffix
                match Guid.TryParse value with
                | true, id when id <> Guid.Empty -> id
                | _ -> invalidOp (sprintf "AAD_TEST_%s must be a nonempty GUID." suffix)
            { AppId = appId "APP_ID"
              TenantId = required "TENANT_ID"
              ReaderAppId = appId "READER_APP_ID"
              ReaderSecret = required "READER_SECRET"
              WriterAppId = appId "WRITER_APP_ID"
              WriterSecret = required "WRITER_SECRET"
              AdminAppId = appId "ADMIN_APP_ID"
              AdminSecret = required "ADMIN_SECRET" }
        else
            let config = ConfigurationBuilder()
                            .AddUserSecrets<Settings>()
                            .Build()
            let settings = Settings.Default
            config.Bind settings
            settings
