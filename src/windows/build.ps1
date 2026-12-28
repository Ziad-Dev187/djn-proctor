# Build the Windows single-file EXE into publish/windows, with the
# licence texts beside it. Restore is locked-mode against
# packages.lock.json; the SDK must satisfy global.json at the repo
# root (.NET 10 LTS), so an older SDK fails here instead of silently
# shipping an older runtime.
# Startup and loader variables that would run code
# inside the SDK or the build are refused, the script
# route must carry no reparse point, and dotnet is
# resolved once to an absolute path outside the tree
# and called by that path, so a planted executable in
# the tree or the working directory cannot pose as
# the SDK through PATH.
if ($args.Count -ne 0) {
  Write-Error "usage: build.ps1 (no arguments)"
  exit 2
}
$ErrorActionPreference = "Stop"
foreach ($name in @("DOTNET_STARTUP_HOOKS", "JAVA_TOOL_OPTIONS",
                    "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")) {
  if (Test-Path "Env:$name") {
    Write-Error "$name is set in the environment; refusing to run from an inherited startup -- unset it and rerun"
    exit 2
  }
}
$route = $PSScriptRoot
while ($route) {
  $item = Get-Item -LiteralPath $route -Force
  if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
    Write-Error "refusing to run through the reparse point $route; run it from the repository copy itself"
    exit 2
  }
  $parent = Split-Path -Parent $route
  if ($parent -eq $route) { break }
  $route = $parent
}
Set-Location (Join-Path $PSScriptRoot "..\..")
$repoRoot = (Get-Location).Path
$dotnetCommand = Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue |
  Select-Object -First 1
if (-not $dotnetCommand) {
  Write-Error "dotnet not found; install the .NET 10 SDK (see global.json)"
  exit 1
}
$dotnet = $dotnetCommand.Source
if (-not [System.IO.Path]::IsPathRooted($dotnet) -or
    $dotnet.StartsWith($repoRoot + [System.IO.Path]::DirectorySeparatorChar,
                       [System.StringComparison]::OrdinalIgnoreCase)) {
  Write-Error "refusing a dotnet inside the tree or found by a relative path: $dotnet"
  exit 2
}
Write-Host "SDK: $(& $dotnet --version)"
if ($LASTEXITCODE -ne 0) { throw "dotnet SDK check failed (see global.json)" }
if (Test-Path publish/windows) { Remove-Item -Recurse -Force publish/windows }
& $dotnet restore src/windows/DjnProctor.App -r win-x64 --locked-mode
if ($LASTEXITCODE -ne 0) { throw "locked restore failed" }
& $dotnet publish src/windows/DjnProctor.App -c Release -r win-x64 `
  --self-contained true --no-restore -o publish/windows
if ($LASTEXITCODE -ne 0) { throw "publish failed" }
Copy-Item LICENSE, NOTICE, THIRD-PARTY-NOTICES.txt publish/windows/
Get-ChildItem publish/windows
Get-FileHash publish/windows/DjnProctor.exe -Algorithm SHA256
