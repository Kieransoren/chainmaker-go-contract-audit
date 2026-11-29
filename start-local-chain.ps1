$ErrorActionPreference = 'Stop'
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine('WSL is required. See README.md for WSL and Docker Desktop setup.')
    exit 4
}

$distro = if ($env:R91_WSL_DISTRO) { $env:R91_WSL_DISTRO } else { 'Ubuntu-22.04' }
$installed = @(& wsl.exe --list --quiet | ForEach-Object { ([string]$_).Replace([string][char]0, '').Trim() })
if ($LASTEXITCODE -ne 0 -or $installed -notcontains $distro) {
    [Console]::Error.WriteLine("WSL distribution '$distro' is unavailable. Set R91_WSL_DISTRO to an installed Ubuntu from wsl --list --quiet.")
    exit 4
}

& wsl.exe --distribution $distro --cd $PSScriptRoot --exec bash ./start-local-chain.sh @args
exit $LASTEXITCODE
