# Build ADScope tests and a self-contained Windows x64 executable.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

dotnet test tests/ADScope.Core.Tests/ADScope.Core.Tests.csproj -c Release --nologo
dotnet publish src/ADScope/ADScope.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:EnableCompressionInSingleFile=true `
  -p:DebugType=none `
  -p:DebugSymbols=false `
  -o artifacts/win-x64

Write-Host "Built artifacts/win-x64/ADScope.exe"
