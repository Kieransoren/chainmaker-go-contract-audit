$ErrorActionPreference = "Stop"
$packagePath = $PSScriptRoot
$linuxPath = (& wsl.exe --distribution Ubuntu-22.04 --exec wslpath -u $packagePath).Trim()
if ($LASTEXITCODE -ne 0) { throw "WSL path conversion failed" }
& wsl.exe --distribution Ubuntu-22.04 --exec bash ($linuxPath + "/run-web.sh")
exit $LASTEXITCODE
