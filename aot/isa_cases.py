"""Independent, original ISA fixtures, separate from the Steam installation."""
from pathlib import Path
import struct,json
from blocks import compile_body, HEADER

def cases():
    for op in ('660feb01','660fef01','660fdb01','0f5401','0f5601','0f5701','660ffe01'):
        yield bytes.fromhex(op+' c3')
    for rex in ('','48'):
        for prefix in ('f2','f3'):
            for value in (0x7fffffffffffffff,0x8000000000000000,0xffffffff):
                yield b'\x48\xb8'+struct.pack('<Q',value)+bytes.fromhex(prefix+rex+'0f2ac0 c3')
            yield bytes.fromhex(prefix+rex+'0f2a01 c3')
    for op in ('58','59','5c','5e'):
        yield bytes.fromhex('f20f2ac0 f20f2aca f20f'+op+'c1 c3')
    for prefix in ('','48'):
        for op in ('a3','ab','b3','bb'):
            for idx in (0,31,32,63,255):
                yield bytes.fromhex('48b80100000000000080 b9')+struct.pack('<I',idx)+bytes.fromhex('39c0 '+prefix+'0f'+op+'c8 0f94c2 c3')
    for prefix in ('','66','48'):
        for code in ('0fc111','0fb111','ff01','ff09','0111','2911','0911','2111','3111','8309ff'):
            for val in (0x7fffffffffffffff,0x8000000080000000,0xffffffffffffffff):
                yield b'\x48\xb8'+struct.pack('<Q',val)+bytes.fromhex('488901 f0'+prefix+code+' c3')
        yield bytes.fromhex('48c70101000000 31c0 f0'+prefix+'0fb111 c3')
    for code in ('0fc011','0fb011','fe01','fe09'):
        yield bytes.fromhex('c6017f b07f f0'+code+' c3')
    for code in ('86c4','86ca','6687ca','87ca','4887ca','4990','4892',
                 '8611','668711','8711','488711','f0488711','488709'):
        yield bytes.fromhex(code+' c3')
    for code in ('d3c0','d3c8','48d3c0','48d3c8','48d3c9'):
        for n in (0,1,2,31,32,33,63,64,65,255):
            yield bytes.fromhex('48b80100000000000080 b9')+struct.pack('<I',n)+bytes.fromhex(code+' c3')
    for op in ('51','5d','5e','5f'):
        for val in (0x3f800000,0x40000000,0x40800000,0x3e000000):
            yield bytes.fromhex('b8000080bf 660f6ec0 b8')+struct.pack('<I',val)+bytes.fromhex('660f6ec8 f30f'+op+'c1 c3')
    for op in ('660f6ec0','660f7ec0','66480f6ec0','66480f7ec0','f30f7ec1','660fd6c1',
               '660f6e01','660f7e01','66480f6e01','66480f7e01','f30f7e01','660fd601'):
        yield bytes.fromhex(op+' c3')
    for prefix in ('','66'):
        for cmp in ('0f2e','0f2f'):
            for value in (0,0x8000000000000000,0xbff00000bf800000,0x3ff000003f800000):
                yield b'\x48\xb8'+struct.pack('<Q',value)+bytes.fromhex('66480f6ec0 0f57c9 '+prefix+cmp+'c1 c3')
    for rex in ('','48'):
        for val in (0,1,0x80000000,0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff):
            for other in (0,1,2,0xffffffffffffffff):
                init=b'\x48\xb8'+struct.pack('<Q',val)+b'\x48\xba'+struct.pack('<Q',other)
                for code in ('0fafc2','6bc2fe','69c201000080','f7e2','f7ea','0faf01'):
                    yield init+bytes.fromhex(rex+code+'c3')
                for code in ('19d0','11d0','19c0','83d0ff','83d8ff'):
                    yield init+bytes.fromhex('4839d0'+rex+code+'c3')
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
    for op in ('660f62','660f6a'):
        for src in ('c0','c1'):
            yield bytes.fromhex(op+src+'c3')
    for op in ('d8','f8'):
        for amount in (0,1,7,8,15,16,255):
            yield bytes.fromhex('660f73'+op)+bytes((amount,0xc3))
    for f in (-123.5,0.0,12.875):
        init=b'\xb8'+struct.pack('<f',f)+bytes.fromhex('660f6ec0')
        for op in ('f30f2cc0','f3480f2cc0','0f5ac0','0f5ac0 f20f2cc0','0f5ac0 f2480f2cc0'):
            yield init+bytes.fromhex(op+' c3')
    for dividend,den,signed in ((-55,7,True),(55,-7,True),(-2147483648,1,True),
                                (0x123456789,5,False),(0xffffffff,0x80000000,False)):
        yield (b'\xb8'+struct.pack('<I',dividend&0xffffffff)+b'\xba'+struct.pack('<I',(dividend>>32)&0xffffffff)
               +b'\xb9'+struct.pack('<I',den&0xffffffff)+bytes.fromhex('f7f9 c3' if signed else 'f7f1 c3'))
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
