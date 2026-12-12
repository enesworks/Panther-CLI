$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
    throw 'This build requires 64-bit Windows.'
}

function Invoke-Checked {
    param([scriptblock]$Command)
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed ($LASTEXITCODE): $Command"
    }
}

$version = '2.2.2'
$archiveName = "WinDivert-$version-A.zip"
$expectedHash = '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15'
$cache = Join-Path $PSScriptRoot '.cache'
$archive = Join-Path $cache $archiveName
$resources = Join-Path $PSScriptRoot 'ui/resources/bin'
$distribution = Join-Path $cache "WinDivert-$version-A"

New-Item -ItemType Directory -Path $cache, $resources -Force | Out-Null
if (-not (Test-Path -LiteralPath $archive) -or (Get-FileHash -LiteralPath $archive).Hash -ne $expectedHash) {
    $url = "https://github.com/basil00/WinDivert/releases/download/v$version/$archiveName"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $archive
}
if ((Get-FileHash -LiteralPath $archive).Hash -ne $expectedHash) {
    throw 'WinDivert archive failed SHA-256 verification.'
}
Expand-Archive -LiteralPath $archive -DestinationPath $cache -Force
foreach ($file in @('WinDivert.dll', 'WinDivert64.sys')) {
    Copy-Item -LiteralPath (Join-Path $distribution "x64/$file") -Destination $resources -Force
    Copy-Item -LiteralPath (Join-Path $distribution "x64/$file") -Destination (Join-Path $PSScriptRoot 'core') -Force
}
Copy-Item -LiteralPath (Join-Path $distribution 'LICENSE') -Destination (Join-Path $resources 'WinDivert-LICENSE.txt') -Force

Push-Location (Join-Path $PSScriptRoot 'core')
try {
    Invoke-Checked { go test ./... }
    Invoke-Checked { go build -trimpath -ldflags '-s -w -H=windowsgui' -o panter-core.exe ./cmd }
    Copy-Item -LiteralPath 'panter-core.exe' -Destination $resources -Force
} finally {
    Pop-Location
}

Push-Location (Join-Path $PSScriptRoot 'ui')
try {
    Invoke-Checked { npm ci }
    Invoke-Checked { npm run build }
    Invoke-Checked { npx --no-install electron-builder --win --publish never }
} finally {
    Pop-Location
}
