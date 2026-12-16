"""Import pinned upstream C sources for the native ENC component only."""
from pathlib import Path
import hashlib, io, sys, tarfile, urllib.request
out = Path(__file__).resolve().parent/'vendor'
out.mkdir(exist_ok=True)
def archive(name, repo, tag, checksum):
    cached = Path(sys.argv[1])/name if len(sys.argv)>1 else None
    if cached and cached.is_file():
        data = cached.read_bytes()
    else:
        with urllib.request.urlopen(f'https://codeload.github.com/{repo}/tar.gz/refs/tags/{tag}', timeout=90) as f:
            data = f.read()
    if hashlib.sha256(data).hexdigest()!=checksum:
        raise ValueError('Archive checksum mismatch: '+name)
    return tarfile.open(fileobj=io.BytesIO(data))
with archive('b3.tar.gz','BLAKE3-team/BLAKE3','1.8.2','6b51aefe515969785da02e87befafc7fdc7a065cd3458cf1141f29267749e81f') as t:
    for name in ['blake3.c','blake3.h','blake3_impl.h','blake3_dispatch.c','blake3_portable.c',
                 *[f'blake3_{arch}_x86-64_windows_gnu.S' for arch in ['sse2','sse41','avx2','avx512']]]:
        (out/name).write_bytes(t.extractfile('BLAKE3-1.8.2/c/'+name).read())
    (out/'BLAKE3-LICENSE.txt').write_bytes(t.extractfile('BLAKE3-1.8.2/LICENSE_A2').read())
with archive('ssl.tar.gz','openssl/openssl','openssl-3.5.4','758b69feed5787dc12d34b0eb29b60d3c9d73d5a64760c62d93a6d26b344d65d') as t:
    def bf(name):
        return t.extractfile('openssl-openssl-3.5.4/crypto/bf/'+name).read().decode()
    (out/'OpenSSL-LICENSE.txt').write_bytes(t.extractfile('openssl-openssl-3.5.4/LICENSE.txt').read())
    (out/'bf_pi.h').write_bytes(bf('bf_pi.h').encode())
    # Only the block-encrypt primitive and key schedule are needed for CTR.
    with (out/'blowfish.inc').open('w',encoding='ascii',newline='\n') as f:
        f.write('// Adapted from OpenSSL 3.5.4: standalone types, internal linkage, encryption only.\n')
        f.write('#define BF_ROUNDS 16\ntypedef uint32_t BF_LONG;\ntypedef struct {BF_LONG P[18], S[1024];} BF_KEY;\n#include "bf_pi.h"\n')
        for name,begin,end in [('bf_local.h','# define BF_ENC','\n#endif'),('bf_enc.c','void BF_encrypt','void BF_decrypt'),('bf_skey.c','void BF_set_key',None)]:
            text=bf(name)
            f.write(text[:text.index('*/')+2]+'\n')
            body=text[text.index(begin):]
            if end:body=body[:body.index(end)]
            f.write(body.replace('void BF_', 'static void BF_')+'\n')
