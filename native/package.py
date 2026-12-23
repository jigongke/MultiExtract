"""Generate the resource list from an explicit allowlist. No user data in distributions."""
from pathlib import Path
import zlib,zipfile,shutil,sys
here=Path(__file__).resolve().parent
dist=here.parent/'dist'
src=dist/'Native'
work=dist/'bundle'
work.mkdir(exist_ok=True)
out=Path(sys.argv[1]).resolve()
out.mkdir(exist_ok=True,parents=True)
files=['MultiExtractSse.dll','BLAKE3-LICENSE.txt','OpenSSL-LICENSE.txt','MultiExtract.exe','SseDecrypt.exe','BouncyCastle.Cryptography.dll','BouncyCastle-LICENSE.md',
       'app.png','arrow.png','libzstd.dll','zstd-LICENSE.txt','libgcc_s_seh-1.dll','libstdc++-6.dll','libwinpthread-1.dll',
       'platforms/qwindows.dll','sqldrivers/qsqlite.dll','tls/qschannelbackend.dll',
       'imageformats/qico.dll','imageformats/qjpeg.dll','imageformats/qwebp.dll']
files.extend('Qt6'+mod+'.dll' for mod in ['Core','Gui','Widgets','Sql','Concurrent','Network'])
files.sort(key=lambda name: (src/name).stat().st_size, reverse=True)
shutil.copyfile(here/'portable.cpp',work/'portable.cpp')
shutil.copyfile(here.parent/'assets/app.ico',work/'app.ico')
rc=[(here/'app.rc').read_text('utf-8-sig').replace('../assets/','')]
header=['struct Item{int number; const wchar_t* name; unsigned long size;};','constexpr Item payload[]={']
with zipfile.ZipFile(out/'MultiExtract-4.0.1-Portable.zip','w',zipfile.ZIP_DEFLATED) as package:
 for n,name in enumerate(files,101):
  data=(src/name).read_bytes()
  package.writestr('MultiExtract/'+name,data)
  (work/f'{n}.z').write_bytes(zlib.compress(data,6))
  rc.append(f'{n} RCDATA "{n}.z"')
  header.append(f'{{{n},L"{name}",{len(data)}}},')
 package.write(here/'README.md','MultiExtract/README.md')
 package.write(here/'THIRD_PARTY.md','MultiExtract/THIRD_PARTY.md')
 for f in (out/'Licenses').rglob('*'):
  if f.is_file():package.write(f,'MultiExtract/'+f.relative_to(out).as_posix())
(work/'payload.h').write_text('\n'.join(header+['};']),encoding='ascii')
(work/'bundle.rc').write_text('\n'.join(rc),encoding='ascii')
