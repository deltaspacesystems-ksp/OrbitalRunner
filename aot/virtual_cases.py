"""Exercise PE virtual transfers with synthetic receivers and real read-only slots."""
import argparse,hashlib,json,struct
from collections import defaultdict,Counter
import pefile
from iced_x86 import Decoder,Mnemonic as M, Register as R,OpKind as K
from module_aot import Unit,compile_body,link,HEADER,Unsupported
from graph import check_tag
from cycle import verify

def prepare(path,profile,tag,viable_only=False):
    src=check_tag(profile)
    info=json.loads((src/'profile.json').read_text())
    pe=pefile.PE(str(path),fast_load=True)
    raw=pe.get_memory_mapped_image()
    if hashlib.sha256(raw).hexdigest()!=info['sha']:raise ValueError('Different PE')
    base=info['base']
    def bounds(name):
        s=next(s for s in pe.sections if s.Name.rstrip(b'\0')==name)
        return s.VirtualAddress,s.VirtualAddress+min(s.SizeOfRawData,s.Misc_VirtualSize)
    start,end=bounds(b'.text')
    lo,hi=bounds(b'.rdata')
    text=raw[start:end]
    tables=defaultdict(list)
    run=0
    # Runs of aligned code pointers are candidates, not evidence of object type.
    for n,(target,) in enumerate(struct.iter_unpack('<Q',raw[lo:hi-(hi-lo)%8])):
        if not base+start<=target<base+end:
            run=0
            continue
        if run and len(tables[target])<12:tables[target].append((base+lo+8*n,run))
        run+=1
    leaves=[]
    viable=set(info['viable'])
    for target,slots in tables.items():
        if viable_only and target not in viable:continue
        off=target-base
        ops=[]
        for i in Decoder(64,raw[off:off+16],ip=target):
            if i.mnemonic==M.RET and i.len==1 and ops:
                leaves.append((target,slots))
                break
            if i.mnemonic not in (M.MOV,M.XOR,M.LEA,M.MOVZX) or i.op0_kind!=K.REGISTER:break
            ops.append(i)
    units={}
    def lower(pc):
        if pc not in units:
            unit=Unit(())
            body=compile_body(text,'unit'+str(pc),base+start,entry=pc,max_steps=24,module=unit)
            if unit.direct:raise Unsupported()
            units[pc]=body
    used=set()
    pairs={}
    kinds=Counter()
    for pc in sorted(viable&set(info['dynamic'])):
        dec=iter(Decoder(64,raw[pc-base:pc-base+32],ip=pc))
        i=next(dec)
        if i.mnemonic==M.SUB and i.op0_register==R.RSP:i=next(dec)
        if not (i.mnemonic==M.MOV and i.op0_register==R.RAX and i.op1_kind==K.MEMORY
                and i.memory_base==R.RCX and i.memory_index==R.NONE and not i.memory_displacement):continue
        j=next(dec)
        if not (j.mnemonic in (M.JMP,M.CALL) and j.op0_kind==K.MEMORY
                and j.memory_base==R.RAX and j.memory_index==R.NONE):continue
        disp=j.memory_displacement
        if disp%8:continue
        try:lower(pc)
        except Unsupported:continue
        for target,slots in leaves:
            if target in used:continue
            table=next((slot-disp for slot,run in slots if run>=disp//8),None)
            if table is None:continue
            try:lower(target)
            except Unsupported:continue
            used.add(target)
            pairs[pc-base]=dict(table=table,target=target)
            kinds['call' if j.mnemonic==M.CALL else 'tail']+=1
            break
        if len(pairs)>=128:break
    print('Synthetic receivers',kinds,flush=True)
    if not pairs:raise ValueError('No candidates matched')
    out=check_tag(tag)
    out.mkdir(parents=True,exist_ok=False)
    (out/'image.bin').write_bytes(raw)
    (out/'regions.txt').write_text(json.dumps(pairs))
    (out/'profile.json').write_text(json.dumps(dict(base=base,sha=info['sha'],pairs=len(pairs))))
    with (out/'blocks.c').open('w') as stream:
        print(HEADER,file=stream)
        for part in link(units):print(part,file=stream)
        for rva in pairs:print(f'int block{rva}(Guest *g){{return run_module(g,{base+rva}ULL);}}',file=stream)

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('exe')
    cli.add_argument('profile')
    cli.add_argument('tag')
    cli.add_argument('--viable-only',action='store_true',help='Only use targets present in the full archive')
    args=cli.parse_args()
    prepare(args.exe,args.profile,args.tag,args.viable_only)
    verify(args.tag)
