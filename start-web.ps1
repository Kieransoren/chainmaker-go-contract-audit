$ErrorActionPreference = "Stop"
& wsl.exe --distribution Ubuntu-22.04 --cd $PSScriptRoot --exec bash ./run-web.sh
exit $LASTEXITCODE
