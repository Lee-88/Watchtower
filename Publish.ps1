# Publish a verified tag and two release assets. Only for the public Watchtower repository.
[CmdletBinding()]
param([switch]$Resume,[switch]$PrepareOnly)
if ($Resume -eq $PrepareOnly) { throw 'Use -PrepareOnly to stage locally or -Resume to publish reviewed archives.' }
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:GIT_TERMINAL_PROMPT='0'
$env:GCM_INTERACTIVE='never'
function Invoke-WatchtowerGit {
    & git @args
    if($LASTEXITCODE -ne 0){throw "Git operation failed ($($args[0]))."}
}
$origin='https://github.com/Lee-88/Watchtower.git'
$api='https://api.github.com/repos/Lee-88/Watchtower'
if((Invoke-WatchtowerGit remote get-url --push origin) -cne $origin -or
   (Invoke-WatchtowerGit remote get-url origin) -cne $origin -or
   (Invoke-WatchtowerGit branch --show-current) -ne 'main'){throw 'Use main in the Watchtower checkout.'}
$version=([xml](Get-Content -LiteralPath Watchtower.csproj -Raw)).Project.PropertyGroup.Version
if($version -notmatch '^\d+\.\d+\.\d+$'){throw 'Invalid version.'}
$tag="v$version"
$stem="Watchtower-$version"
$binary=Join-Path $PSScriptRoot "dist\$stem-win-x64.zip"
$source=Join-Path $PSScriptRoot "dist\$stem-source.zip"
if(!(Test-Path -LiteralPath $binary)){throw 'Build the release before publishing.'}
if($PrepareOnly){
    if((Invoke-WatchtowerGit rev-parse HEAD) -ne (Invoke-WatchtowerGit rev-parse origin/main)){throw 'Fetch and review main before preparing a release.'}
    if((Invoke-WatchtowerGit tag -l $tag)){throw 'This version already has a tag. Increment Version first.'}
    $last=Invoke-WatchtowerGit describe --tags --abbrev=0 --match 'v[0-9]*'
    if([version]$version -le [version]($last.Substring(1))){throw 'Release version must increase.'}
    foreach($ref in @('HEAD',$last)){
        if(Invoke-WatchtowerGit ls-tree --name-only $ref -- banner.jpeg){
            if(!(Test-Path -LiteralPath banner.jpeg -PathType Leaf)){throw 'Restore the README banner before publishing.'}
        }
    }
    if(Test-Path -LiteralPath banner.jpeg -PathType Leaf){
        if(!(Get-Content -LiteralPath README.md -Raw -Encoding utf8).TrimStart().StartsWith('![Watchtower](banner.jpeg)')){
            throw 'Keep ![Watchtower](banner.jpeg) as the first line of README.md.'
        }
    }
    $files=@(Invoke-WatchtowerGit ls-files --cached --others --exclude-standard)
    $allow='^(?:BrowserLink/(?:manifest\.json|firefox\.json|worker\.js)|Core/[^/]+\.cs|Sensors/[^/]+\.cs|Tests/(?:CookieWorker\.js|[^/]+\.cs|Tests\.csproj|packages\.lock\.json)|Web/[^/]+\.(?:js|css|html)|(?:docs|Documentation)/[^/]+\.md|\.gitignore|AGENTS\.md|Build\.ps1|Publish\.ps1|NuGet\.Config|packages\.lock\.json|Program\.cs|README\.md|LICENSE|banner\.jpeg|THIRD-PARTY\.txt|Watchtower\.(?:ico|csproj))$'
    foreach($path in $files){
        if($path -notmatch $allow){throw "Review unexpected repository path before publishing: $path"}
        if(!(Test-Path -LiteralPath $path)){continue}
        if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Unexpected link: $path"}
        if($path -ne 'banner.jpeg' -and $path -notlike '*.ico' -and (Select-String -LiteralPath $path -Pattern 'gh[pousr]_[a-zA-Z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|BEGIN [A-Z ]*PRIVATE KEY|AKIA[A-Z0-9]{16}' -Quiet)){throw "Review possible secret in $path"}
    }
    if(@(Invoke-WatchtowerGit diff --cached --name-only).Count){throw 'Review staged changes first.'}
    Invoke-WatchtowerGit add -- $files
    if (@(Invoke-WatchtowerGit diff --cached --name-only).Count) {
        Invoke-WatchtowerGit commit -m "Release Watchtower $version"
    }
    Invoke-WatchtowerGit tag $tag
    Invoke-WatchtowerGit archive --format=zip "--output=$source" $tag
    Write-Host "Prepared $tag locally. Review both archives before using -Resume."
    return
}
$sha=Invoke-WatchtowerGit rev-parse "refs/tags/$tag^{commit}"
if($sha -ne (Invoke-WatchtowerGit rev-parse HEAD)){throw 'The release tag must match HEAD.'}
if(!(Test-Path -LiteralPath $source)){throw 'Missing source archive.'}
if(!(Test-Path -LiteralPath "docs/Release-$version.md")){throw 'Missing release notes.'}
if(Invoke-WatchtowerGit status --porcelain){throw 'The checkout changed after preparation.'}
$files=@($source,$binary)
$hashes=@{}
foreach($f in $files){$hashes[[IO.Path]::GetFileName($f)]=(Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()}
$auth="protocol=https`nhost=github.com`n`n" | git credential fill | ConvertFrom-StringData
if(!$auth.password){throw 'Sign in to github.com using Git Credential Manager.'}
$headers=@{Authorization="Bearer "+$auth.password;Accept='application/vnd.github+json'}
function Invoke-ReleaseApi([string]$path,[string]$verb='GET',$data=$null){
    $params=@{Headers=$headers;Uri=$api+$path;Method=$verb;MaximumRedirection=0;UseBasicParsing=$true}
    if($null -ne $data){$params['Body']=($data|ConvertTo-Json);$params['ContentType']='application/json'}
    Invoke-RestMethod @params
}
$repo=Invoke-ReleaseApi ''
if($repo.visibility -cne 'public' -or $repo.full_name -cne 'Lee-88/Watchtower' -or $repo.id -ne 1503293799 -or $repo.owner.id -ne 52921992){throw 'Repository identity or visibility changed.'}
Invoke-WatchtowerGit push --atomic origin main "refs/tags/$tag"
if((Invoke-ReleaseApi "/git/ref/tags/$tag").object.sha -ne $sha){throw 'Remote tag mismatch.'}
$release=Invoke-ReleaseApi '/releases?per_page=100' | ForEach-Object { $_ } | Where-Object tag_name -eq $tag | Select-Object -First 1
if(!$release){
    $notes=(Get-Content -LiteralPath "docs/Release-$version.md" -Raw -Encoding utf8).TrimEnd()+"`n`n### SHA-256`n`n"
    foreach($name in ($hashes.Keys|Sort-Object)){$notes+="- $name ``$($hashes[$name])```n"}
    $release=Invoke-ReleaseApi '/releases' POST @{tag_name=$tag;name="Watchtower $version";target_commitish=$sha;draft=$true;body=$notes}
}
$rid=[long]$release.id
foreach($f in $files){
    $name=[IO.Path]::GetFileName($f)
    $asset=$release.assets|Where-Object name -eq $name
    if(!$asset){
        if(!$release.draft){throw 'Existing release is immutable.'}
        $url="https://uploads.github.com/repos/Lee-88/Watchtower/releases/$rid/assets?name=$name"
        $asset=Invoke-RestMethod -Uri $url -Headers $headers -Method Post -ContentType application/zip -InFile $f -MaximumRedirection 0 -UseBasicParsing -TimeoutSec 600
    }
    if($asset.state -ne 'uploaded' -or $asset.digest -ne "sha256:$($hashes[$name])" -or $asset.size -ne (Get-Item -LiteralPath $f).Length){throw "Remote asset verification failed: $name"}
    Write-Host "Verified $name $($asset.digest)"
}
if($release.draft){$release=Invoke-ReleaseApi "/releases/$rid" PATCH @{draft=$false}}
if($release.draft){throw 'Release is still a draft.'}
Write-Host $release.html_url
