import os,subprocess,zipfile,shutil,tempfile
from pathlib import Path
src=Path(__file__).resolve().parent
out=src.parent/'dist'
with tempfile.TemporaryDirectory(dir=out) as t:
 d=Path(t);(d/'accept.marker').touch();(d/'inputs').mkdir()
 for i in range(5):
  with zipfile.ZipFile(d/'inputs'/f'Example-{i+1}.zip','w') as z:z.writestr('sample.txt',bytes([i])*4194304)
 result=subprocess.run([out/'Native/accept.exe',d],env={**os.environ,'QT_QPA_PLATFORM':'windows'},capture_output=True,timeout=300)
 for f in d.glob('*.png'):shutil.copyfile(f,out/f.name)
 print(result.returncode,result.stderr.decode(errors='replace')[:400])
 if (d/'report.txt').exists():print((d/'report.txt').read_text('utf8'))
 assert result.returncode==0
 files=list((d/'out').glob('*.txt'))
 assert len(files)==4 and len({p.read_bytes()[:1] for p in files})==4
 assert b'fixture' not in (d/'MultiExtractNative/password_vault.json').read_bytes()
 assert not list(d.rglob('*.log'))
 print('PASS 4 different results, cancelled 1, no plaintext password or automatic logs')
