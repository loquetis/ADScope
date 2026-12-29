# Contributing to ADScope

Thanks for helping improve ADScope. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report bugs and suggest features

Use [GitHub Issues](https://github.com/loquetis/ADScope/issues):

- **Bugs:** include the ADScope version, Windows version, steps to reproduce, expected vs actual behavior, and any logs or screenshots. Redact passwords, LAPS secrets, BitLocker keys, and other directory secrets.
- **Features:** describe the problem, the change you want, and how you would use it.

Do **not** open a public issue for a security problem. Follow [SECURITY.md](SECURITY.md).

## Development workflow

1. Fork [loquetis/ADScope](https://github.com/loquetis/ADScope) and clone your fork.
2. Create a branch from `main`.
3. Make your change.
4. Build and run the tests (below).
5. Open a pull request against `main` and fill in the pull request template.

Keep pull requests focused. Match the existing C# style: file-scoped namespaces, nullable reference types, implicit usings, and the .NET 8 SDK pinned in `global.json`.

## Build, run, and test

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). The published app is a Windows x64 WPF executable (`net8.0-windows`). Linux and macOS can run the unit tests and cross-compile that executable; the app itself runs only on Windows.

**Tests** (no domain required):

```bash
dotnet test tests/ADScope.Core.Tests/ADScope.Core.Tests.csproj -c Release
```

**Windows build** (runs tests, then publishes):

```powershell
.\build.ps1
```

**Linux or macOS build** (same tests and publish):

```bash
./build.sh
```

Output: `artifacts/win-x64/ADScope.exe`

**Run:** copy `ADScope.exe` to a Windows 10 or Windows 11 64-bit PC and start it. The published build is self-contained. Use it only on domains you administer.

See [README.md](README.md) for requirements, features, and limitations.
