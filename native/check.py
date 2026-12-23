import os,sys,tempfile,subprocess,zipfile,shutil
from pathlib import Path
root=Path(__file__).resolve().parent
app=root.parent/'dist/Native/check.exe'
seven='C:/Program Files/7-Zip/7z.exe'
def run(path,engine,pw,expected=True,content=None,target=None):
 with tempfile.TemporaryDirectory(dir=root) as tmp:
  cmd=[app,path,engine,tmp]+([str(target)] if target else [])
  r=subprocess.run(cmd,env={**os.environ,'QT_QPA_PLATFORM':'offscreen','ME_TEST':pw},timeout=360)
  log=(Path(tmp)/'result.txt').read_text('utf8')
  print(path.name,engine,r.returncode,[s for s in log.splitlines() if 'SHA-256' in s or 'ERR_' in s or '引擎 ·' in s],flush=True)
  assert (r.returncode==0)==expected
  out=Path(target) if target else Path(tmp)/'final'
  if content is not None:
   files=[f for f in out.rglob('*') if f.is_file()]
   assert len(files)==1 and files[0].read_bytes()==content
  elif expected and path.suffix!='.enc':
   assert ((out/'file.txt') if (out/'file.txt').exists() else (out/'folder/file.txt')).read_bytes()==b'hello'
if len(sys.argv)>1:
 run(Path(sys.argv[1]),'7zip',os.environ['ME_SAMPLE'])
else:
 with tempfile.TemporaryDirectory(dir=root) as tmp:
  p=Path(tmp)
  (p/'file.txt').write_bytes(b'hello')
  samples=root.parent.parent/'enc-probe'
  if samples.exists():
   for i in range(3):
    run(samples/f'sample{i}.enc','7zip','Fixture-\u517c\u5bb9-\U0001f9ea',content=(samples/f'expected{i}.bin').read_bytes())
   run(samples/'sample1.enc','7zip','wrong',False)
   damaged=bytearray((samples/'sample1.enc').read_bytes());damaged[-1]^=1
   (p/'damaged.enc').write_bytes(damaged)
   run(p/'damaged.enc','7zip','Fixture-\u517c\u5bb9-\U0001f9ea',False)
  subprocess.run([seven,'a','-pfixture','-mhe=on','a.7z','file.txt'],cwd=p,check=True,stdout=subprocess.DEVNULL)
  with zipfile.ZipFile(p/'archive.zip','w') as z:z.write(p/'a.7z','a.7z')
  (p/'movie.mp4').write_bytes(b'video'*5000+(p/'archive.zip').read_bytes())
  for engine in ['7zip','bandizip']:run(p/'movie.mp4',engine,'|wrong|fixture')
  run(p/'a.7z','7zip','bad',False)
  rar=Path('C:/Program Files/WinRAR/Rar.exe')
  if rar.exists():
   subprocess.run([rar,'a','-hpfixture','a.rar','file.txt'],cwd=p,check=True,stdout=subprocess.DEVNULL)
   for engine in ['winrar','unrar']:run(p/'a.rar',engine,'fixture')
  (p/'fake.mp4').write_bytes(b'padding'*1000+(p/'a.7z').read_bytes())
  run(p/'fake.mp4','7zip','fixture')
  with zipfile.ZipFile(p/'outer.zip','w') as z:z.writestr('file.txt','hello')
  raw=(p/'outer.zip').read_bytes()
  (p/'volume.zip.001').write_bytes(raw[:60])
  (p/'volume.zip.002').write_bytes(raw[60:])
  run(p/'volume.zip.001','7zip','')
  (p/'folder').mkdir();(p/'folder/file.txt').write_bytes(b'hello')
  subprocess.run([seven,'a','dir.7z','folder'],cwd=p,check=True,stdout=subprocess.DEVNULL)
  cur=root.drive.upper()
  for drv in ['D:','E:','F:','U:']:
   if drv!=cur and Path(drv+'/').exists():
    try:
     with tempfile.TemporaryDirectory(dir=drv+'/') as xvol:
      run(p/'dir.7z','7zip','',target=Path(xvol)/'final')
     break
    except PermissionError:
     pass
