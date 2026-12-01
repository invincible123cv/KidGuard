<#
.SYNOPSIS
  Creates the lab server certificate (certs\server.crt + certs\server.key) and prints the pin.
.DESCRIPTION
  Wrapper around tools\gen_certs.py (needs Python with the 'cryptography' package, which is in
  server\requirements.txt). Self-signed certificates are for the lab only: the agent PINS this
  exact certificate, so no certificate authority is involved.
.EXAMPLE
  .\tools\gen_certs.ps1 -ExtraHost 192.168.56.1
#>
param(
    [string[]]$ExtraHost = @(),
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path $here 'gen_certs.py'

$python = $null
foreach ($candidate in @('py', 'python', 'python3')) {
    if (Get-Command $candidate -ErrorAction SilentlyContinue) { $python = $candidate; break }
}
if (-not $python) { throw 'Python was not found on PATH. Install Python 3.11+ first.' }

$argList = @($script)
foreach ($h in $ExtraHost) { $argList += @('--host', $h) }
if ($Force) { $argList += '--force' }

& $python @argList
if ($LASTEXITCODE -ne 0) { throw "gen_certs.py failed with exit code $LASTEXITCODE" }
