[CmdletBinding()]
param(
    [ValidatePattern('^[a-z0-9][a-z0-9_.-]*$')]
    [string]$ImageName = 'apt-agent',
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]*$')]
    [string]$Tag = 'b-v10',
    [string]$Python = 'python',
    [string]$DockerPath = '',
    [string]$DockerContext = '',
    [ValidateSet('A', 'B')]
    [string]$Track = 'B'
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $DockerPath) {
    $dockerCommand = Get-Command docker -ErrorAction SilentlyContinue
    if ($dockerCommand) { $DockerPath = $dockerCommand.Source }
    else {
        $DockerPath = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\DockerDesktop\resources\bin\docker.exe'
    }
}
if (-not (Test-Path -LiteralPath $DockerPath -PathType Leaf)) { throw 'Docker CLI not found. Pass -DockerPath with its absolute path.' }
$DockerPath = [System.IO.Path]::GetFullPath($DockerPath)
$env:Path = [System.IO.Path]::GetDirectoryName($DockerPath) + [System.IO.Path]::PathSeparator + $env:Path
if ($DockerContext) { $env:DOCKER_CONTEXT = $DockerContext }
if ($Tag -eq 'latest') {
    throw 'Choose a versioned tag instead of latest.'
}
& $DockerPath info --format '{{.OSType}}'
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine is not available.' }
$imageReference = "${ImageName}:${Tag}"
& $DockerPath build --platform linux/amd64 --build-arg "AGENT_TRACK=$Track" --tag $imageReference $projectRoot
if ($LASTEXITCODE -ne 0) { throw 'Image build failed.' }

$testsDirectory = Join-Path $projectRoot 'tests'
$trainingDirectory = Join-Path $projectRoot 'data'
if (Test-Path -LiteralPath $testsDirectory) {
    & $DockerPath run --rm --network none --platform linux/amd64 `
        --mount "type=bind,source=$testsDirectory,target=/validation/tests,readonly" `
        --mount "type=bind,source=$trainingDirectory,target=/validation/data,readonly" `
        --mount "type=bind,source=$projectRoot/scripts,target=/validation/scripts,readonly" `
        --workdir /validation --env AGENT_TRACK=A --entrypoint python $imageReference `
        -m unittest discover -s /validation/tests -v
    if ($LASTEXITCODE -ne 0) { throw 'Container regression tests failed; no submission archive was exported.' }
}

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
& $DockerPath save --output $archivePath $imageReference
if ($LASTEXITCODE -ne 0) { throw 'Image export failed.' }
Get-FileHash -LiteralPath $archivePath -Algorithm SHA256
Write-Output "Submission image: $archivePath"
Write-Output "Offline container validation: $validationPath"
