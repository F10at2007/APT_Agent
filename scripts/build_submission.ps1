[CmdletBinding()]
param(
    [ValidatePattern('^[a-z0-9][a-z0-9_.-]*$')]
    [string]$ImageName = 'apt-agent',
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]*$')]
    [string]$Tag = 'v3',
    [string]$Python = 'python'
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$dockerCommand = Get-Command docker -ErrorAction SilentlyContinue
if (-not $dockerCommand) {
    throw 'Docker CLI not found. Install and start Docker Desktop with the WSL 2 backend first.'
}
if ($Tag -eq 'latest') {
    throw 'Choose a versioned tag instead of latest.'
}
& docker info --format '{{.OSType}}'
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine is not available.' }
$imageReference = "${ImageName}:${Tag}"
& docker build --platform linux/amd64 --tag $imageReference $projectRoot
if ($LASTEXITCODE -ne 0) { throw 'Image build failed.' }

$runName = 'container-' + [guid]::NewGuid().ToString('N')
$validationPath = Join-Path $projectRoot (Join-Path '.local-output' $runName)
& $Python (Join-Path $PSScriptRoot 'evaluate_training.py') --offline --image $imageReference --output $validationPath
if ($LASTEXITCODE -ne 0) { throw 'Container validation failed; no submission archive was exported.' }

$distDirectory = Join-Path $projectRoot 'dist'
[System.IO.Directory]::CreateDirectory($distDirectory) | Out-Null
$archivePath = Join-Path $distDirectory "${ImageName}_${Tag}.tar"
if (Test-Path -LiteralPath $archivePath) {
    throw "Archive already exists. Choose a new tag: $archivePath"
}
& docker save --output $archivePath $imageReference
if ($LASTEXITCODE -ne 0) { throw 'Image export failed.' }
Get-FileHash -LiteralPath $archivePath -Algorithm SHA256
Write-Output "Submission image: $archivePath"
Write-Output "Offline container validation: $validationPath"
