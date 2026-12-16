import os,sys,tempfile,subprocess
from pathlib import Path
repo=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(repo.parent))
os.environ['MULTIEXTRACT_ACCEPTANCE_CHECKOUT']=repo.name
from accept_multiextract import TestDesktop,PEA,wait_exit
with tempfile.TemporaryDirectory(dir=repo/'dist') as tmp:
 d=Path(tmp)
 src=d/'file.txt'
 src.write_bytes(b'hello')
 desktop=TestDesktop()
 try:
  with desktop.launch([PEA,'PEA',d/'archive','0','PCOMPRESS0','SHA256','SHA256','EAX','HIDDEN','fixture123','NOKEYFILE','FROMCL',src],d,os.environ) as info:
   wait_exit(desktop,info)
  archive,=d.glob('*.pea')
  r=subprocess.run([repo/'dist/Native/check.exe',archive,'7zip',d],env={**os.environ,'ME_TEST':'wrongtest|fixture123','QT_QPA_PLATFORM':'offscreen'},timeout=30)
  print((d/'result.txt').read_text('utf8'))
  assert r.returncode==0 and (d/'final/file.txt').read_bytes()==b'hello'
 finally:desktop.shutdown()
