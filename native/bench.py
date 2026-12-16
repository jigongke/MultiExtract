"""Time only the helper (including tag verification), not final file hashing."""
import hashlib,os,sys,subprocess,time,tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]/'dist'
source=Path(sys.argv[1])
for variant in sys.argv[2:]:
    with tempfile.TemporaryDirectory(dir=root) as td:
        dest=Path(td)/'output.zip'
        t=time.perf_counter()
        p=subprocess.run([root/variant/'SseDecrypt.exe',source,dest],capture_output=True,timeout=300,check=True)
        elapsed=time.perf_counter()-t
        with dest.open('rb') as f:
            digest=hashlib.file_digest(f,'sha256').hexdigest()
        print(variant,round(elapsed,3),round(source.stat().st_size/elapsed/2**20,2),digest,flush=True)
