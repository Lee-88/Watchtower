[CmdletBinding()]
param(
    [switch]$GetSdk,
    [switch]$VerifyDesktop,
    [switch]$CheckUpdates
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_NOLOGO = '1'
$version = ([xml](Get-Content -LiteralPath 'Watchtower.csproj' -Raw)).Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Unexpected build version' }
$out = Join-Path $PSScriptRoot "dist\Watchtower-$version"
# Publishing is a separate, manual step. See docs/Releases.md.
$sdk = Join-Path $PSScriptRoot '.tools\dotnet\dotnet.exe'
if ($GetSdk) {
    $info = Invoke-RestMethod 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json'
    $target = $info.'latest-sdk'
    if ($target -notmatch '^10\.0\.\d+$') { throw 'Unexpected .NET SDK version' }
    $uri = "https://builds.dotnet.microsoft.com/dotnet/Sdk/$target/dotnet-sdk-$target-win-x64.zip"
    $asset = @($info.releases.sdk.files | Where-Object { $_.url -eq $uri })
    if ($asset.Count -ne 1 -or $asset[0].hash -notmatch '^[A-Fa-f0-9]{128}$') { throw 'Unexpected SDK metadata' }
    $tools = Join-Path $PSScriptRoot '.tools'
    New-Item -ItemType Directory -Path $tools -Force | Out-Null
    $destination = Join-Path $tools "sdk-$target"
    $sdk = Join-Path $destination 'dotnet.exe'
    if (!(Test-Path -LiteralPath $sdk)) {
        $archive = Join-Path $tools ("sdk-" + [Guid]::NewGuid().ToString("N") + ".zip")
        try {
            Write-Host "Downloading Microsoft .NET SDK $target for Windows x64"
            $ProgressPreference='SilentlyContinue'
            Invoke-WebRequest -Uri $uri -OutFile $archive -UseBasicParsing
            if ((Get-FileHash -LiteralPath $archive -Algorithm SHA512).Hash -ne $asset[0].hash) { throw 'SDK checksum mismatch' }
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [IO.Compression.ZipFile]::ExtractToDirectory($archive,$destination)
        } finally {
            if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
        }
    }
} elseif (!(Test-Path -LiteralPath $sdk)) {
    $found = Get-ChildItem -Path '.tools\sdk-10.0.*\dotnet.exe' -File -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($found) { $sdk = $found.FullName } else { $sdk = (Get-Command 'dotnet.exe').Source }
}
if ((& $sdk --version) -notmatch '^10\.0\.') {
    throw 'This build targets .NET 10. Run .\Build.ps1 -GetSdk to fetch and verify the current Windows x64 .NET 10 SDK in .tools.'
}
function Invoke-WatchtowerBuildStep {
    & $sdk @args
    if ($LASTEXITCODE -ne 0) { throw "Build step failed ($LASTEXITCODE) $args" }
}
Invoke-WatchtowerBuildStep restore Tests/Tests.csproj --locked-mode
Invoke-WatchtowerBuildStep package list --project Watchtower.csproj --vulnerable --include-transitive --no-restore
if ($CheckUpdates) { Invoke-WatchtowerBuildStep package list --project Watchtower.csproj --outdated --highest-minor --no-restore }
Invoke-WatchtowerBuildStep run --project Tests -c Release --no-restore
if ($VerifyDesktop) { Invoke-WatchtowerBuildStep run --project Watchtower.csproj -c Debug --no-restore -- --verify }

if (Get-Process -Name Watchtower -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $out 'Watchtower.exe') }) {
    throw 'That release is running. Increment Version in Watchtower.csproj to publish alongside it.'
}
Invoke-WatchtowerBuildStep publish Watchtower.csproj --no-restore -c Release -o $out
if(Test-Path -LiteralPath banner.jpeg -PathType Leaf){
    if((Get-Item -LiteralPath banner.jpeg).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'The banner must be a regular file.'}
    Copy-Item -LiteralPath banner.jpeg -Destination $out -Force
}
foreach ($family in 'Chromium','Firefox') {
    $extension = Join-Path $out "BrowserLink\$family"
    New-Item -ItemType Directory -Path $extension -Force | Out-Null
    $manifest = if ($family -eq 'Firefox') { 'firefox.json' } else { 'manifest.json' }
    Copy-Item -LiteralPath "BrowserLink\$manifest" -Destination "$extension\manifest.json"
    Copy-Item -LiteralPath 'BrowserLink\worker.js' -Destination $extension
}
Copy-Item -LiteralPath README.md,LICENSE,THIRD-PARTY.txt -Destination $out -Force
$doc = Join-Path $out 'docs'
New-Item -ItemType Directory -Path $doc -Force | Out-Null
Copy-Item -Path 'docs\*.md' -Destination $doc -Force

# The same chapter files render on GitHub, inside the desktop and in a standalone offline browser.
$guide = Join-Path $out 'Documentation'
New-Item -ItemType Directory -Path $guide -Force | Out-Null
Copy-Item -LiteralPath Web/guide.html -Destination (Join-Path $guide 'index.html') -Force
Copy-Item -LiteralPath Web/styles.css,Web/guide.css,Web/icons.js,Web/menu.js,Web/guide.js -Destination $guide -Force
$chapters = @{}
foreach ($chapter in Get-ChildItem -LiteralPath Documentation -Filter '*.md' -File) {
    $chapters[$chapter.BaseName] = Get-Content -LiteralPath $chapter.FullName -Raw -Encoding utf8
    Copy-Item -LiteralPath $chapter.FullName -Destination $guide -Force
}
$menuText = Get-Content Web/menu.js -Raw -Encoding utf8
$views = @([regex]::Matches($menuText, "(?m)^  ([a-z]+):\[") | ForEach-Object { $_.Groups[1].Value })
foreach ($key in ($views + 'README')) {
    if (!$chapters.ContainsKey($key)) { throw "Missing guide chapter for $key" }
}
if ($chapters.Count -ne ($views.Count + 1)) { throw 'Guide chapters and navigation do not match.' }
$guideData = @{topic='README';version=$version;chapters=$chapters} | ConvertTo-Json -Compress -Depth 4
Set-Content -LiteralPath (Join-Path $guide 'guide-data.js') -Value ('const guideData=' + $guideData + ';') -Encoding utf8

$license = Join-Path $out 'notices'
New-Item -ItemType Directory -Path $license -Force | Out-Null
$folders = (Get-Content -LiteralPath obj/project.assets.json -Raw | ConvertFrom-Json).packageFolders.PSObject.Properties.Name
$assets = Get-Content -LiteralPath obj/project.assets.json -Raw | ConvertFrom-Json
$catalog = @($assets.libraries.PSObject.Properties)
# Self-contained Windows runtime packs are listed as downloads, separately from the dependency graph.
foreach ($pack in $assets.project.frameworks.PSObject.Properties.Value.downloadDependencies) {
    if ($pack.name -notin 'Microsoft.NETCore.App.Runtime.win-x64','Microsoft.WindowsDesktop.App.Runtime.win-x64') { continue }
    if ($pack.version -notmatch '^\[(\d+\.\d+\.\d+),') { throw "Unexpected runtime pack version for $($pack.name)" }
    $key = "$($pack.name)/$($Matches[1])"
    $catalog += [pscustomobject]@{ Name=$key; Value=@{path=$key.ToLowerInvariant()} }
}
foreach ($lib in $catalog) {
    if (!$lib.Value.path) { continue }
    foreach ($root in $folders) {
        $pkgDir = Join-Path $root $lib.Value.path
        if (!(Test-Path -LiteralPath $pkgDir)) { continue }
        foreach ($item in Get-ChildItem -LiteralPath $pkgDir -File | Where-Object { $_.Name -match '^(LICENSE|NOTICE|THIRD.PARTY.NOTICES)(\..*)?$' }) {
            $label = $lib.Name.Replace('/','-')+'-'+$item.Name
            Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $license $label) -Force
        }
    }
}
$hashFile = Join-Path $out 'SHA256SUMS.txt'
Get-ChildItem -LiteralPath $out -Recurse -File | Where-Object { $_.FullName -ne $hashFile } |
    Sort-Object FullName | ForEach-Object {
        (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash + '  ' + $_.FullName.Substring($out.Length + 1)
    } | Set-Content -LiteralPath $hashFile -Encoding utf8
$zip = Join-Path $PSScriptRoot "dist\Watchtower-$version-win-x64.zip"
Compress-Archive -LiteralPath $out -DestinationPath $zip -CompressionLevel Optimal -Force
Get-FileHash -LiteralPath $zip -Algorithm SHA256
