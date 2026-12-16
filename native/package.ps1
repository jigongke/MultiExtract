param([string]$Qt="$PSScriptRoot\..\..\native-tools",[string]$Output="$PSScriptRoot\..\..\..\outputs\v4.0.0")
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$env:Path="$((Resolve-Path $Qt).Path)\Tools\mingw1310_64\bin;$env:Path"
python package.py $Output
if($LASTEXITCODE){throw 'Packaging failed'}
Set-Location ../dist/bundle
windres bundle.rc -O coff -o bundle.o
if($LASTEXITCODE){throw 'Resource build failed'}
g++ -O2 -std=c++20 -s -static -municode -mwindows portable.cpp bundle.o -lz -lole32 -lshell32 -o "$Output\MultiExtract-4.0.0-x64.exe"
if($LASTEXITCODE){throw 'Launcher build failed'}
Get-FileHash "$Output\*.exe","$Output\*.zip" | ForEach-Object {$_.Hash.ToLower()+'  '+(Split-Path $_.Path -Leaf)} | Set-Content "$Output\SHA256SUMS.txt" -Encoding ascii
