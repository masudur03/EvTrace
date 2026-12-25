# Makes the two ZIPs that users download, each with its SHA-256: the standard one with .NET inside, and a small one without it.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$version = ([xml](Get-Content Directory.Build.props)).Project.PropertyGroup.InformationalVersion
Remove-Item dist -Recurse -Force -ErrorAction SilentlyContinue
$lines = foreach ($kind in 'standard', 'small') {
    $name = if ($kind -eq 'small') { "EvTrace-$version-small" } else { "EvTrace-$version" }; $out = "dist/$name"; $own = if ($kind -eq 'small') { 'false' } else { 'true' }
    dotnet publish src/EvTrace.App -c Release -r win-x64 --self-contained $own -p:DebugType=none -o $out | Out-Host
    if ($LASTEXITCODE) { throw 'The build failed.' }
    Copy-Item README.md, CHANGELOG.md, LICENSE, samples, docs $out -Recurse
    $sums = Get-ChildItem $out -Recurse -File | ForEach-Object { "$((Get-FileHash $_ -Algorithm SHA256).Hash.ToLower())  $([IO.Path]::GetRelativePath((Resolve-Path $out), $_.FullName).Replace('\','/'))" }
    $sums | Set-Content "$out/SHA256SUMS.txt"
    $zip = "dist/$name.zip"; Compress-Archive $out $zip
    $hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower(); "$hash  $name.zip" | Set-Content "$zip.sha256"
    "- ``$name.zip``: ``$hash``"
}
# The newest part of the release notes, followed by the hashes.
$notes = (Get-Content CHANGELOG.md -Raw) -split '(?m)^# ' | Where-Object { $_.Trim() } | Select-Object -First 1
"# $notes`n## SHA-256`n`n$($lines -join "`n")" | Set-Content dist/notes.md
Get-Content dist/notes.md
