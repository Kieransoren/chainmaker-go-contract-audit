$ErrorActionPreference = 'Stop'
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine('WSL is required. See README.md for Ubuntu-22.04 and Docker Desktop setup.')
    exit 4
}

& wsl.exe --distribution Ubuntu-22.04 --cd $PSScriptRoot --exec bash ./start-local-chain.sh @args
exit $LASTEXITCODE
