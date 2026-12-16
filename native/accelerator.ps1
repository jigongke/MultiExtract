param([string]$Qt="$PSScriptRoot\..\..\native-tools", [string]$Out="$PSScriptRoot\..\dist\Native")
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$env:Path="$((Resolve-Path $Qt).Path)\Tools\mingw1310_64\bin;$env:Path"
$units=(Get-ChildItem vendor/*.c,vendor/*.S).FullName
gcc -shared -static -O3 -s -fno-strict-aliasing -finline-limit=3000 fast.c @units -o "$Out/MultiExtractSse.dll"
if($LASTEXITCODE){throw 'Native SSE compilation failed'}
$compiler="$env:SystemRoot/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
& $compiler /nologo /target:exe /platform:x64 /optimize+ /define:NATIVE_PREVIEW "/reference:$Out/BouncyCastle.Cryptography.dll" "/out:$Out/SseDecrypt.exe" ..\sse\native\SseDecrypt.cs ..\sse\native\Shacal2CtrEngine.cs FastSse.cs
if($LASTEXITCODE){throw 'SSE wrapper compilation failed'}
Copy-Item vendor/*LICENSE.txt $Out
