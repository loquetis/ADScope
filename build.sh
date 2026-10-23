#!/usr/bin/env bash
# Build ADScope tests and a self-contained Windows x64 executable.
set -euo pipefail
cd "$(dirname "$0")"

if [[ -x "${HOME}/.dotnet/dotnet" && -z "${DOTNET_ROOT:-}" ]]; then
  export DOTNET_ROOT="${HOME}/.dotnet"
  export PATH="${DOTNET_ROOT}:${PATH}"
fi

dotnet test tests/ADScope.Core.Tests/ADScope.Core.Tests.csproj -c Release --nologo
dotnet publish src/ADScope/ADScope.csproj -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true \
  -p:DebugType=none \
  -p:DebugSymbols=false \
  -o artifacts/win-x64

echo "Built artifacts/win-x64/ADScope.exe"
