import os,sys,tempfile,json,zipfile,time,sqlite3,shutil
real=len(sys.argv)>1
from pathlib import Path
repo=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(repo.parent))
os.environ['MULTIEXTRACT_ACCEPTANCE_CHECKOUT']=repo.name
from accept_multiextract import TestDesktop,wait_exit,until,PasswordKeeper
from unittest.mock import patch
exe=Path(os.environ.get('ME_SMOKE_EXE',repo.parent.parent/'outputs/v4.0.1/MultiExtract-4.0.1-x64.exe'))
with tempfile.TemporaryDirectory(dir=repo/'dist') as tmp:
 d=Path(tmp)
 legacy=d/'MultiExtract'
 legacy.mkdir()
 profile=d/'MultiExtractNative'
 target=d/'test-output'
 config=dict(layers=4 if real else 1,verify_final=True,final_outdir=str(target),organize_final=True,engine_pref='7zip')
 (legacy/'config.json').write_text(json.dumps(config),'utf8')
 with patch.dict(os.environ,{'APPDATA':tmp}):
  secrets=os.environ['ME_SAMPLE'].split('|') if real else ['Fixture-兼容-🧪']
  assert PasswordKeeper(5).save_layer_profile(len(secrets),[(pw,'auto','zip') for pw in secrets])
 old=(legacy/'password_vault.json').read_bytes()
 first=Path(sys.argv[1]) if real else repo.parent/'enc-probe/sample1.enc'
 second=d/'第二个 测试.zip'
 with zipfile.ZipFile(second,'w') as z:z.writestr('second.txt','hello')
 desktop=TestDesktop()
 env={**os.environ,'APPDATA':tmp}
 def rows():
  db=profile/'task_history.sqlite3'
  if not db.exists():return []
  con=sqlite3.connect(db)
  try:return [json.loads(r[0]) for r in con.execute('select result from tasks where result is not null')]
  finally:con.close()
 def windows():
  return [h for h in desktop._windows(desktop.enum_windows,desktop.handle) if desktop.text(h).startswith('破壳解压   ·')]
 try:
  with desktop.launch([exe,'--quick-extract',first],d,env) as a:
   until(windows,'main window')
   until(rows,'first result',240)
   print('First:',[(r.get('error_code'),r.get('verified_files')) for r in rows()],flush=True)
   with desktop.launch([exe,'--quick-extract',second],d,env) as b:
    wait_exit(desktop,b)
    until(lambda:len(rows())==2,'second result')
    assert len(windows())==1
    assert sorted(r['verified_files'] for r in rows())==([1,469] if real else [1,1])
    assert (target/'second.txt').read_bytes()==b'hello'
    assert (legacy/'password_vault.json').read_bytes()==old
    print('PASS real launcher, one window, quick extract, compatible DPAPI profile, SHA and isolated history')
    desktop.post(windows()[0],0x10,0,0)
    wait_exit(desktop,a)
 finally:
  for h in windows():desktop.post(h,0x10,0,0)
  desktop.shutdown()
