namespace AADTests

open System
open System.Net.Http
open System.Threading
open System.Threading.Tasks

open Microsoft.Identity.Client

open AAD

/// An NSwag-like service proxy
type ResourceProxy =
    abstract provision: unit->Task
    abstract read: unit->Task<string>
    abstract write: unit->Task<string>
    abstract httpClient: HttpClient
    abstract address: Uri

type ProxyException(status) = 
    inherit exn()
    member __.Denied = status = System.Net.HttpStatusCode.Forbidden

module ResourceProxy =

    let internal mkNew (address:Uri) (httpClient:HttpClient) withHeaders =
        { new ResourceProxy with 
            member __.httpClient = httpClient
            member __.address = address
            member __.provision() = 
                backgroundTask {
                    use r = new HttpRequestMessage(Method = HttpMethod.Head,
                                                   RequestUri = address)
                    withHeaders r.Headers
                    let! response = httpClient.SendAsync r
                    if int response.StatusCode > 400 then
                        raise (ProxyException response.StatusCode)
                } :> Task
            member __.read() = 
                backgroundTask {
                    use r = new HttpRequestMessage(Method = HttpMethod.Get,
                                                   RequestUri = address)
                    withHeaders r.Headers
                    let! response = httpClient.SendAsync r
                    let! content = response.Content.ReadAsStringAsync()
                    if int response.StatusCode > 400 then
                        raise (ProxyException response.StatusCode)
                    return content
                }
            member __.write() = 
                backgroundTask {
                    use r = new HttpRequestMessage(Method = HttpMethod.Put,
                                                   RequestUri = address)
                    withHeaders r.Headers
                    let! response = httpClient.SendAsync r
                    let! content = response.Content.ReadAsStringAsync()
                    if int response.StatusCode > 400 then
                        raise (ProxyException response.StatusCode)
                    return content
                }
        }
    
    let mkDefault (address:Uri) (httpClient:HttpClient) =
        mkNew address httpClient ignore
        
    let authenticate =
        Dictionary.memoize (fun (scopes:seq<Scope>, clientId, source, authority: Uri) ->
            let assertion = Func<CancellationToken, Task<string>>(fun ct -> AssertionSource.readAsync ct source)
            let app = ConfidentialClientApplicationBuilder.Create(ClientId.toString clientId)
                        .WithClientAssertion(assertion)
                        .WithAuthority(authority)
                        .Build()
            fun (proxy:ResourceProxy) ->
                task {
                    try
                        return! ProxyAuthenticator.ofConfidentialClient
                            (HeaderSetter.bearerAuthorization >> mkNew proxy.address proxy.httpClient)
                            scopes app
                    with
                    | :? OperationCanceledException as e ->
                        return raise (OperationCanceledException(e.CancellationToken))
                    | _ ->
                        // Do not surface token-exchange responses or exception details in TRX.
                        return invalidOp (sprintf "Federated authentication failed for %s." (ClientId.toString clientId))
                }
        )
