"""Search short PE ranges for complete static links. Never execute Windows imports."""
from collections import Counter
import json,pathlib,struct,sys,pefile
from iced_x86 import Decoder, Mnemonic as M, OpKind as K
from blocks import IMPORTS,EXTRA,compile_body,Unsupported,HEADER

p=pefile.PE(sys.argv[1], fast_load=True)
p.parse_data_directories(directories=[1])
base=p.OPTIONAL_HEADER.ImageBase
iat={i.address:(dll.dll.decode().lower(),i.name.decode()) for dll in p.DIRECTORY_ENTRY_IMPORT
     for i in dll.imports if i.name}
names=sorted({n for d,n in iat.values() if d=='kernel32.dll' and n in EXTRA})
print('New imports present:', names,flush=True)
d=p.OPTIONAL_HEADER.DATA_DIRECTORY[3]
image=p.get_memory_mapped_image()
parts={base+a:image[a:b] for a,b,_ in struct.iter_unpack('<III',p.get_data(d.VirtualAddress,d.Size))
       if 0<b-a<=512}
stats=Counter()
records={}
out=pathlib.Path('.local')
out.mkdir(exist_ok=True)
with (out/'linked.c').open('w') as f:
    f.write(HEADER.replace('static U read_le','static __attribute__((always_inline)) U read_le'))
    for entry,raw in parts.items():
        edges=set()
        api=False
        for i in Decoder(64,raw,ip=entry):
            if i.mnemonic not in (M.JMP,M.CALL):continue
            if i.op0_kind==K.NEAR_BRANCH64 and i.near_branch_target in parts and i.near_branch_target!=entry:
                edges.add(i.near_branch_target)
            if i.is_ip_rel_memory_operand and i.ip_rel_memory_address in iat:
                api=True
        if not (edges or api):continue
        stats['candidate']+=1
        try:
            body=compile_body(raw,'link'+str(entry),entry,iat,
                              regions={e:parts[e] for e in edges},runtime=True)
        except Unsupported:continue
        if 'goto leave;' not in body:continue
        if any('win_'+n+'(' in body for n in names):stats['new_import']+=1
        if not any(f'L{e}:' in body for e in edges):continue
        stats['multi_region']+=1
        if 'win_' not in body:
            stats['freestanding']+=1
            f.write(body)
            records[entry]={e:parts[e].hex() for e in [entry,*edges]}
(out/'linked.json').write_text(json.dumps(records))
print(stats)
