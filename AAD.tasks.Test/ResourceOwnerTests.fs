namespace AADTests

open System
open System.Threading
open System.Threading.Tasks
open Xunit
open Swensen.Unquote
open AAD
open AADTests.TestsCommon
    

/// Fixture to share initialization across all  3BodyProblem tests
type Parties() =
    let settings = Settings.Load()
    let mutable last = None
    let init httpClient =
        backgroundTask {
            match last with
            | Some args -> return args
            | _ ->
                let cts = new CancellationTokenSource()
                let! address = Sample.start cts
                                            httpClient
                                            [Audience settings.Audience]
                                            settings.Authority
                let proxy = ResourceProxy.mkDefault (Uri address)
                                                    httpClient
                                            
                last <- Some(cts, proxy)
                return last.Value
        }
    
    interface IDisposable with
        member __.Dispose() =
            match last with
            | Some(cts,_) -> cts.Cancel()
            | _ -> ()
            
    member __.Settings = settings
    member __.Init httpClient = init httpClient
    

[<Trait("Category","integration")>]
type ThreeBodyProblem(output: Xunit.Abstractions.ITestOutputHelper, fixture: Parties) =
    let httpClient = mkHttpClient output
    let settings = fixture.Settings

    let assertForbidden (read: unit -> Task<string>) =
        task {
            let! error = Assert.ThrowsAsync<ProxyException>(Func<Task>(fun () -> read ()))
            error.Denied =! true
        }
    
    interface IClassFixture<Parties>

    [<Fact>]
    member __.``Admin can write and read`` () =
        backgroundTask {
          let! _, proxy = fixture.Init httpClient
          let requestor = 
            proxy |> TaskRequestor.mkNew (ResourceProxy.authenticate ([Scope settings.Scope], ClientId settings.AdminAppId, settings.AdminAssertion, settings.Authority))
          let! response = requestor.Call (fun p -> p.read())
          response =! "Read!"
          let! response = requestor.Call (fun p -> p.write())
          response =! "Written!"
        }

    [<Fact>]
    member __.``Writer can write but not read`` () =
        backgroundTask {
          let! _, proxy = fixture.Init httpClient
          let requestor = 
            proxy |> TaskRequestor.mkNew (ResourceProxy.authenticate ([Scope settings.Scope], ClientId settings.WriterAppId, settings.WriterAssertion, settings.Authority))
          do! assertForbidden (fun () -> requestor.Call (fun p -> p.read()))
          let! response = requestor.Call (fun p -> p.write())
          response =! "Written!"
        }

    [<Fact>]
    member __.``Reader can read`` () =
        backgroundTask {
          let! _, proxy = fixture.Init httpClient
          let requestor = 
            proxy |> TaskRequestor.mkNew (ResourceProxy.authenticate ([Scope settings.Scope], ClientId settings.ReaderAppId, settings.ReaderAssertion, settings.Authority))
          let! response = requestor.Call (fun p -> p.read())
          response =! "Read!"
        }

    [<Fact>]
    member __.``Anonymous read is forbidden`` () =
        backgroundTask {
          let! _, proxy = fixture.Init httpClient
          do! proxy.provision()
          do! assertForbidden proxy.read
        } 