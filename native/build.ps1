param([string]$Qt="$PSScriptRoot\..\..\native-tools")
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$Qt=(Resolve-Path $Qt).Path
$mingw="$Qt\Tools\mingw1310_64\bin"
$env:Path="$mingw;$Qt\bin;$env:Path"
$out="$PSScriptRoot\..\dist\Native"
New-Item -ItemType Directory -Force $out | Out-Null
foreach($name in 'Qt6Core','Qt6Gui','Qt6Widgets','Qt6Sql','Qt6Network','Qt6Concurrent'){
 Copy-Item "$Qt\bin\$name.dll" $out
}
foreach($dll in 'libstdc++-6.dll','libgcc_s_seh-1.dll','libwinpthread-1.dll'){Copy-Item "$mingw\$dll" $out}
foreach($plugin in 'platforms/qwindows','platforms/qoffscreen','sqldrivers/qsqlite','tls/qschannelbackend','imageformats/qjpeg','imageformats/qico','imageformats/qwebp'){
 New-Item -ItemType Directory -Force "$out/$(Split-Path $plugin)" | Out-Null
 Copy-Item "$Qt/plugins/$plugin.dll" "$out/$plugin.dll"
}
Copy-Item ../assets/app.png $out
Copy-Item arrow.png $out
Copy-Item "C:/Program Files/Git/ucrt64/bin/libzstd.dll" $out
Copy-Item "C:/Program Files/Git/ucrt64/share/licenses/zstd/LICENSE" "$out/zstd-LICENSE.txt"
if(!(Test-Path "$out/BouncyCastle.Cryptography.dll")){
 Push-Location ..
 try {python -c "from build_windows import prepare_sse;from pathlib import Path;import tempfile,shutil; t=tempfile.TemporaryDirectory(); shutil.copytree(prepare_sse(Path(t.name)),Path('dist/Native'),dirs_exist_ok=True)"
 if($LASTEXITCODE){throw 'SSE build failed'}} finally {Pop-Location}
}
& (Join-Path $PSScriptRoot 'accelerator.ps1') -Qt $Qt -Out $out
if($LASTEXITCODE){throw 'SSE accelerator build failed'}
windres app.rc -O coff -o ../dist/icon.o
if($LASTEXITCODE){throw 'icon'}
$includes=@('','QtCore','QtWidgets','QtGui','QtSql','QtConcurrent','QtNetwork') | ForEach-Object {"-I$Qt/include/$_"}
g++ -std=c++20 -O2 -s -mwindows -finput-charset=UTF-8 -fexec-charset=UTF-8 @includes main.cpp ../dist/icon.o "-L$Qt/lib" -lQt6Widgets -lQt6Gui -lQt6Network -lQt6Sql -lQt6Concurrent -lQt6Core -lcrypt32 -lbcrypt -lz "$out/libzstd.dll" -o "$out/MultiExtract.exe"
if($LASTEXITCODE){throw 'C++ build failed'}
