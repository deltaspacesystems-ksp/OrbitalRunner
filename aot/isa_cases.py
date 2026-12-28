"""Independent, original ISA fixtures, separate from the Steam installation."""
from pathlib import Path
import struct,json
from blocks import compile_body, HEADER

def cases():
    for rex in (b'',b'\x48'):
        for op in [0xc0,0xc8,0xe0,0xe8,0xf8]:
            for n in (0,1,2,7,31,32,33,63,64,255):
                for val in (0x8444100080000001,0x2184571111111111):
                    yield b'\x48\xb8'+struct.pack('<Q',val)+rex+bytes([0xc1,op,n,0xc3])
    for code in ('98','4898','6698','99','4899','6699'):
        for val in (0xffffffffffffffff,0x10000000800000ff):
            yield b'\x48\xb8'+struct.pack('<Q',val)+bytes.fromhex(code+'c3')
    for op in ('0f14c1','0f15c1','660f14c1','660f15c1','0f1401','0f1501'):
        yield bytes.fromhex(op+'c3')
    for mask in (0,0x1b,0x4e,0x93,0xe4,0xff):
        for op in ('0fc6c1','660f70c1','0fc6c0','660f70c0'):
            yield bytes.fromhex(op)+bytes([mask,0xc3])
    for op in ('58','59','5c'):
        yield bytes.fromhex('0f57c0 0f57c9 f30f'+op+'c1 c3')
    for prefix in ('f2','f3'):
        for form in ('0f10c1','0f11c1','0f1001','0f1101'):
            yield bytes.fromhex(prefix+form+'c3')

if __name__=='__main__':
    out=Path('.local/isa')
    out.mkdir(exist_ok=True,parents=True)
    data=bytearray()
    regions={}
    with (out/'blocks.c').open('w') as stream:
        stream.write(HEADER)
        for raw in cases():
            rva=len(data)
            stream.write(compile_body(raw,f'block{rva}',0x140000000+rva))
            regions[rva]=''
            data.extend(raw.ljust(32,b'\xcc'))
    (out/'image.bin').write_bytes(data)
    (out/'regions.txt').write_text(json.dumps(regions))
    (out/'profile.json').write_text(json.dumps({'base':0x140000000}))
