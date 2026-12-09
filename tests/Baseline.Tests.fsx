#!/usr/bin/env -S dotnet fsi
open System
open System.Diagnostics
open System.Text

let root = IO.Path.GetFullPath(IO.Path.Combine(__SOURCE_DIRECTORY__, ".."))
let start = ProcessStartInfo("dotnet", WorkingDirectory = root, RedirectStandardOutput = true, RedirectStandardError = true)
["fsi"; "build.fsx"; "--list"] |> List.iter start.ArgumentList.Add
let output = StringBuilder()
let child = new Process(StartInfo = start)
child.OutputDataReceived.Add(fun e -> if not (isNull e.Data) then lock output (fun () -> output.AppendLine e.Data |> ignore))
child.ErrorDataReceived.Add(fun e -> if not (isNull e.Data) then lock output (fun () -> output.AppendLine e.Data |> ignore))
child.Start() |> ignore
child.BeginOutputReadLine()
child.BeginErrorReadLine()
if not (child.WaitForExit(120000)) then
    child.Kill(true)
    failwith "Target listing timed out."
child.WaitForExit()
if child.ExitCode <> 0 then failwith (output.ToString())
for name in ["clean"; "restore"; "build"; "test"; "integration"; "registerSample"; "unregisterSample"; "meta"; "generateDocs"; "watchDocs"; "releaseDocs"; "package"; "publish"; "release"; "ci"] do
    if not (output.ToString().Split('\n') |> Array.exists (fun line -> line.Trim() = name || line.Trim().StartsWith(name + " "))) then
        failwithf "Missing local target %s" name
printfn "PASS: all fifteen local targets retained"
child.Dispose()
