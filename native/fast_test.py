"""Windows x64. Compare the native CTR path to separately installed OpenSSL ECB."""
import ctypes as c
from pathlib import Path

native=c.CDLL(str(Path(__file__).resolve().parents[1]/'dist/Native/MultiExtractSse.dll'))
ref=c.CDLL('C:/Program Files/Git/ucrt64/bin/libcrypto-3-x64.dll')
ptr=c.c_void_p
native.bf_init_key.argtypes=[ptr,ptr,c.c_int]
native.bf_xor.argtypes=[ptr,ptr,ptr,c.c_int,c.c_int,c.c_int64]
ref.BF_set_key.argtypes=[ptr,c.c_int,ptr]
ref.BF_ecb_encrypt.argtypes=[ptr,ptr,ptr,c.c_int]
assert native.bf_size()==4168
schedule=c.create_string_buffer(4168)
expected=c.create_string_buffer(4168)
block=c.create_string_buffer(8)
cases=0
for n in [16,56]:
    key=bytes(range(n))
    ref.BF_set_key(expected,n,key)
    native.bf_init_key(schedule,key,n)
    assert expected.raw==schedule.raw
    for nonce in [0,2**64-2,0x1020304050607080]:
        for offset in [0,8,2**32+24,2**40]:
            for size in [0,1,7,8,9,31,32,33,63,64,65,257,4095]:
                data=bytes(i%251 for i in range(size+20))
                buffer=c.create_string_buffer(data,len(data))
                native.bf_xor(schedule,nonce.to_bytes(8,'big'),buffer,9,size,offset)
                stream=bytearray()
                for j in range(0,size,8):
                    ctr=(nonce+(offset+j)//8)%(2**64)
                    ref.BF_ecb_encrypt(ctr.to_bytes(8,'big'),block,expected,1)
                    stream.extend(block.raw)
                want=bytes(x^y for x,y in zip(data[9:9+size],stream))
                assert buffer.raw==data[:9]+want+data[9+size:]
                cases+=1
print('PASS',cases,'Blowfish CTR comparisons including carry, guard bytes, tails and 64-bit offsets')
