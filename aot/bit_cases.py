"""Differential checks for CL shifts, scans, flag consumers and packed SSE.

Set AOT_LD64 to the local ld64.lld executable before running this script.
"""
import json
import struct
from blocks import compile_body, HEADER
from cycle import verify, check_tag

def cases():
    for op in ('660f62','660f6a','0f16','0f12','0f55','660f55','660fdf','0f5b'):
        for src in ('c0','c1'):
            yield bytes.fromhex(op+src+' c3'),True
    for x,y in ((0,0x80000000),(0x80000000,0),(0xc0000000,0x40800000),
                (0x40800000,0x3f800000),(0x3f800000,0x3f800000)):
        init=(b'\xb8'+struct.pack('<I',x)+bytes.fromhex('660f6ec0 b8')+
              struct.pack('<I',y)+bytes.fromhex('660f6ec8'))
        for op in ('5d','5f','51'):
            yield init+bytes.fromhex('0f'+op+'c1 c3'),True
        for predicate in range(8):
            yield init+bytes.fromhex('0fc2c1')+bytes([predicate,0xc3]),True
    for value in (0x7f800000,0x7fc00000,0xbf800000):
        yield b'\xb8'+struct.pack('<I',value)+bytes.fromhex('660f6ec8 0f51c1 c3'),False
    for rex in ('','48'):
        for opcode in ('e0','e8','f8','e1','e9','f9'):
            for count in (0,1,2,31,32,33,63,64,65,255):
                for value in (0x8444100080000001,0x2184571111111111):
                    init=b'\x48\xb8'+struct.pack('<Q',value)+b'\xb9'+struct.pack('<I',count)
                    yield init+bytes.fromhex('39c0 '+rex+'d3'+opcode+' c3'),True
    for prefix in ('66','','48'):
        for scan in ('bc','bd'):
            for value in (0,1,0x8000,0x80000000,1<<63,0xffffffffffffffff):
                init=b'\x48\xb8'+struct.pack('<Q',value)
                width={'66':16,'':32,'48':64}[prefix]
                nonzero=bool(value&((1<<width)-1))
                yield init+bytes.fromhex(prefix+'0f'+scan+'c0 0f94c2 c3'),nonzero
                yield init+bytes.fromhex('488901 '+prefix+'0f'+scan+'11 c3'),nonzero
    # BSR leaves CF, SF and OF undefined. A masked zero count must not
    # clear this state. A nonzero rotation defines CF, preserving SF.
    for code,ok in [('0f92c2',False),('d3e0 0f98c2',False),('d3c0 0f92c2',False),
                    ('ffc1 0f92c2',False),('b101 d3c0 0f92c2',True),
                    ('b101 d3c0 0f98c2',False),('b101 d3e0 0f90c2',True),
                    ('b102 d3e0 0f90c2',False),('b102 d3e0 0f92c2',True)]:
        yield bytes.fromhex('b804000000 b920000000 0fbdc0 '+code+' c3'),ok

def run(tag,fixtures):
    out=check_tag(tag)
    out.mkdir(exist_ok=True,parents=True)
    data=bytearray()
    regions={}
    expected=set()
    unpack=set()
    base=0x140000000
    with (out/'blocks.c').open('w') as stream:
        stream.write(HEADER)
        for raw,ok in fixtures:
            rva=len(data)
            stream.write(compile_body(raw,f'block{rva}',base+rva))
            regions[rva]=''
            if ok:expected.add(str(rva))
            if raw.startswith((b'\x66\x0f\x62',b'\x66\x0f\x6a')):unpack.add(str(rva))
            data.extend(raw)
    (out/'image.bin').write_bytes(data)
    (out/'regions.txt').write_text(json.dumps(regions))
    (out/'profile.json').write_text(json.dumps({'base':base}))
    verify(tag)
    for pattern in ('random','pointers','aligned','zero'):
        actual=set(json.loads((out/f'passed-{pattern}.json').read_text()))
        # Some Unicorn builds clear the upper YMM half on legacy PUNPCK.
        # Keep these separately reported, never include them in passes.
        uncertain=set(json.loads((out/f'uncertain-{pattern}.json').read_text()))
        assert uncertain<=unpack and actual==expected-uncertain,(pattern,actual^expected,uncertain)

if __name__=='__main__':
    run('bit-cases',cases())
