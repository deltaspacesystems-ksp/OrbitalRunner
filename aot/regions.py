"""Inventory closed regions from the exception directory. All outputs stay local."""
from collections import Counter
import json, pathlib, struct, sys, re
import pefile
from blocks import IMPORTS, HEADER, compile_body, Unsupported

pe=pefile.PE(sys.argv[1],fast_load=True)
pe.parse_data_directories(directories=[1])
iat={}
for lib in pe.DIRECTORY_ENTRY_IMPORT:
    dll=lib.dll.decode().lower()
    for entry in lib.imports:
        if entry.name and entry.name.decode() in IMPORTS.get(dll,()):
            iat[entry.address]=(dll,entry.name.decode())
print('IAT',sorted(iat.values()),flush=True)
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
base=pe.OPTIONAL_HEADER.ImageBase
image=pe.get_memory_mapped_image()
stats=Counter()
out=pathlib.Path('.local')
out.mkdir(exist_ok=True)
data={}
with (out/'blocks.c').open('w') as f:
    f.write(HEADER)
    for start,end,_ in struct.iter_unpack('<III',pe.get_data(d.VirtualAddress,d.Size)):
        if not 0<end-start<=512:continue
        stats['scanned']+=1
        raw=image[start:end]
        try: body=compile_body(raw,'block'+str(start),base+start,iat)
        except Unsupported: continue
        if 'goto leave;' not in body:continue
        stats['accepted']+=1
        if re.search(r'if\(!?g->[szoc]',body): stats['branch']+=1
        for key,token in [('calls','depth++;'),('simd','g->v['),('iat','win_'),('store','write_le(')]:
            if token in body:stats[key]+=1
        data[start]=raw.hex()
        f.write(body)
print(stats)
(out/'regions.txt').write_text(json.dumps(data))
