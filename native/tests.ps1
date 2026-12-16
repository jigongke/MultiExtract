param([string]$Qt="$PSScriptRoot\..\..\native-tools")
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$Qt=(Resolve-Path $Qt).Path
$env:Path="$Qt/Tools/mingw1310_64/bin;$env:Path"
$includes=@('','QtCore','QtWidgets','QtGui','QtSql','QtConcurrent','QtNetwork') | ForEach-Object {"-I$Qt/include/$_"}
if(Test-Path 'C:/Program Files/Git/ucrt64/bin/libcrypto-3-x64.dll'){
 python -X utf8 fast_test.py
 if($LASTEXITCODE){throw 'CTR test failed'}
}
foreach($name in 'check','accept'){
 [string[]]$unit=if($name -eq 'check'){@('check.cpp')}else{@('-DACCEPTANCE','main.cpp')}
 g++ -std=c++20 -O1 -s @includes @unit "-L$Qt/lib" -lQt6Widgets -lQt6Gui -lQt6Network -lQt6Sql -lQt6Concurrent -lQt6Core -lcrypt32 -lbcrypt -lz ../dist/Native/libzstd.dll -o "../dist/Native/$name.exe"
 if($LASTEXITCODE){throw 'Compiler failure'}
 python -X utf8 "$name.py"
 if($LASTEXITCODE){throw "$name failed"}
}
if(Test-Path 'C:/Program Files/PeaZip/pea.exe'){
 python -X utf8 pea_test.py
 if($LASTEXITCODE){throw 'PEA failed'}
}
python -X utf8 smoke.py
if($LASTEXITCODE){throw 'Packaged launch failed'}
