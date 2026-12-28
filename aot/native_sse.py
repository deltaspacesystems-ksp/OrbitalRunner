"""Native oracle for original SSE shuffle fixtures on Windows x64 only.
Never compile guest or third-party bytes here. Instructions are fixed below.
"""
import ctypes
from pathlib import Path
import struct
import subprocess
from iced_x86 import Decoder, Mnemonic as M, OpKind as K, Register as R
from isa_cases import cases

names={M.UNPCKLPS:'unpcklps',M.UNPCKHPS:'unpckhps',M.UNPCKLPD:'unpcklpd',
       M.UNPCKHPD:'unpckhpd',M.SHUFPS:'shufps',M.PSHUFD:'pshufd'}

def build():
    if not ctypes.windll.kernel32.IsProcessorFeaturePresent(39):raise RuntimeError('AVX unavailable')
    root=Path('.local/isa')
    asm=['.text']
    mapping={}
    for j,raw in enumerate(cases()):
        i=Decoder(64,raw).decode()
        if i.mnemonic not in names:continue
        assert i.op0_register==R.XMM0 and raw[i.len:]==b'\xc3'
        source='(%rcx)' if i.op1_kind==K.MEMORY else {R.XMM1:'%xmm1',R.XMM0:'%xmm0'}[i.op1_register]
        mask=f'${i.immediate8},' if i.op_count==3 else ''
        fn=f'example{j}'
        asm.extend([f'.globl {fn}',f'{fn}:','vmovdqu (%rdx),%ymm0','vmovdqu 32(%rdx),%ymm1',
                    f'{names[i.mnemonic]} {mask}{source},%xmm0','vmovdqu %ymm0,(%rdx)','vzeroupper','ret'])
        mapping[j*32]=(fn,raw)
    source=root/'oracle.s'
    source.write_text('\n'.join(asm)+'\n')
    export=root/'exports.c'
    export.write_text('\n'.join(f'#pragma comment(linker, "/export:{fn}")' for fn,_ in mapping.values())+'\n')
    path=(root/'native.dll').resolve()
    subprocess.run(['.tools/ziglang/zig.exe','cc','-shared','-mavx',str(source),str(export),'-o',str(path)],check=True)
    lib=ctypes.CDLL(str(path))
    def compare(rva,image,vec,data):
        if rva not in mapping:return None
        name,raw=mapping[rva]
        if image[rva:rva+len(raw)]!=raw:raise ValueError('fixture mismatch')
        fn=getattr(lib,name)
        fn.argtypes=(ctypes.c_void_p,ctypes.c_void_p)
        fn.restype=None
        buf=ctypes.create_string_buffer(64)
        v=ctypes.create_string_buffer(vec[:64],64)
        align=(-ctypes.addressof(buf))%16
        ctypes.memmove(ctypes.addressof(buf)+align,data,16)
        fn(ctypes.addressof(buf)+align,v)
        return v.raw[:32]
    return compare
