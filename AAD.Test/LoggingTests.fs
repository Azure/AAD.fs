module AADTests.LoggingTests

open System
open System.Net
open System.Net.Http
open Xunit
open Swensen.Unquote

[<CollectionDefinition("Environment", DisableParallelization = true)>]
type EnvironmentCollection() = class end

[<Collection("Environment")>]
type Diagnostics() =
    [<Theory>]
    [<InlineData("true", false)>]
    [<InlineData("false", true)>]
    member _.``HTTP diagnostics expose sensitive details only in local mode`` (mode, expectedLogging) =
        task {
            let previous = Environment.GetEnvironmentVariable "AAD_TEST_USE_ENVIRONMENT"
            Environment.SetEnvironmentVariable("AAD_TEST_USE_ENVIRONMENT", mode)
            try
                let messages = ResizeArray<string>()
                let log template fields =
                    messages.Add(template + (fields |> List.map (snd >> string) |> String.concat " "))
                use inner =
                    { new HttpMessageHandler() with
                        override _.SendAsync(_, _) =
                            System.Threading.Tasks.Task.FromResult(
                                new HttpResponseMessage(HttpStatusCode.OK, Content = new StringContent("response-secret"))) }
                use logger = new Logging.HttpClientLogger(inner, log)
                use client = new HttpClient(logger)
                use request = new HttpRequestMessage(HttpMethod.Post, "https://example.test?secret=query-secret")
                request.Headers.Authorization <- Headers.AuthenticationHeaderValue("Bearer", "bearer-secret")
                request.Content <- new StringContent("client_secret=request-secret")
                use! response = client.SendAsync request
                let! body = response.Content.ReadAsStringAsync()
                body =! "response-secret"
                for secret in ["bearer-secret"; "request-secret"; "response-secret"; "query-secret"] do
                    expectedLogging =! (messages |> Seq.exists (fun message -> message.Contains secret))
            finally
                Environment.SetEnvironmentVariable("AAD_TEST_USE_ENVIRONMENT", previous)
        }
