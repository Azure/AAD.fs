module AADTests.LoggingTests

open System.Net
open System.Net.Http
open Xunit
open Swensen.Unquote

type Diagnostics() =
    [<Theory>]
    [<InlineData(false)>]
    [<InlineData(true)>]
    member _.``HTTP payload logging requires explicit opt-in`` (diagnostics: bool) =
        task {
            let messages = ResizeArray<string>()
            let log template fields =
                messages.Add(template + (fields |> List.map (snd >> string) |> String.concat " "))
            use inner =
                { new HttpMessageHandler() with
                    override _.SendAsync(_, _) =
                        System.Threading.Tasks.Task.FromResult(
                            new HttpResponseMessage(HttpStatusCode.OK, Content = new StringContent("response-secret"))) }
            use logger = new Logging.HttpClientLogger(inner, log, diagnostics)
            use client = new HttpClient(logger)
            use request = new HttpRequestMessage(HttpMethod.Post, "https://example.test?secret=query-secret")
            request.Headers.Authorization <- Headers.AuthenticationHeaderValue("Bearer", "bearer-secret")
            request.Content <- new StringContent("client_secret=request-secret")
            use! response = client.SendAsync request
            let! body = response.Content.ReadAsStringAsync()
            body =! "response-secret"
            for secret in ["bearer-secret"; "request-secret"; "response-secret"; "query-secret"] do
                diagnostics =! (messages |> Seq.exists (fun message -> message.Contains secret))
        }
