param(
    [Parameter(Mandatory=$true)][ValidateSet("install","update","start","stop","dev")][string]$Action,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Options
)
$ErrorActionPreference = "Stop"
& python (Join-Path $PSScriptRoot "manage.py") $Action @Options
exit $LASTEXITCODE
