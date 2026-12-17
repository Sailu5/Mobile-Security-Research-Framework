param(
    [Parameter(Mandatory = $true)]
    [string]$InputPath,

    [string]$OutputPath
)

$ErrorActionPreference = "Stop"

$inputFile = (Resolve-Path $InputPath).Path

if (-not $OutputPath) {
    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($inputFile)
    $OutputPath = Join-Path (Get-Location) "$baseName.bundle.js"
}

$outputFile = [System.IO.Path]::GetFullPath($OutputPath)
$source = [System.IO.File]::ReadAllText($inputFile)

# Add Java bridge only when the script uses Java APIs.
$usesJava = $source -match '\bJava\s*\.\s*(perform|use)\s*\('
$hasBridgeImport = $source -match "frida-java-bridge"

$tempFile = Join-Path (Get-Location) (".msrf-hook-" + [guid]::NewGuid().ToString() + ".js")

try {
    if ($usesJava -and -not $hasBridgeImport) {
        $source = "import Java from 'frida-java-bridge';`n" + $source
        Write-Host "Java API detected: adding Java bridge."
    }
    else {
        Write-Host "No additional Java bridge import required."
    }

    [System.IO.File]::WriteAllText(
        $tempFile,
        $source,
        [System.Text.UTF8Encoding]::new($false)
    )

    & npx frida-compile $tempFile -o $outputFile

    if ($LASTEXITCODE -ne 0) {
        throw "frida-compile failed with exit code $LASTEXITCODE"
    }

    Write-Host "Bundle created: $outputFile"
}
finally {
    if (Test-Path $tempFile) {
        Remove-Item $tempFile -Force
    }
}
