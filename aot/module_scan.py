"""Private module census and local AOT batch export. Never executes a PE."""
import argparse,struct,json,hashlib
from collections import Counter,deque
from pathlib import Path
import pefile
from iced_x86 import Decoder
from graph import check_tag,CODES
from constructors import constructors
from module_aot import Unit,compile_body,Unsupported,link,HEADER

MAX_STEPS=16384

def scan(path,tag,limit):
    out=check_tag(tag)
    out.mkdir(parents=True,exist_ok=False)
    pe=pefile.PE(str(path),fast_load=True)
    if pe.FILE_HEADER.Machine!=0x8664:raise ValueError('Expected x64')
    from blocks import import_table
    iat=import_table(pe)
    base=pe.OPTIONAL_HEADER.ImageBase
    image=pe.get_memory_mapped_image()
    section=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text' and s.Characteristics&0x20000000)
    start=section.VirtualAddress
    end=start+min(section.Misc_VirtualSize,section.SizeOfRawData)
    text=image[start:end]
    table=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    roots={base+a for a,b,_ in struct.iter_unpack('<III',pe.get_data(table.VirtualAddress,table.Size))
           if start<=a<b<=end}
    ep=pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if start<=ep<end:roots.add(base+ep)
    arrays=constructors(text,base+start,image,base,iat)
    callbacks={pc for _,targets in arrays.values() for pc in targets if base+start<=pc<base+end}
    seen=roots|callbacks
    pending=deque(sorted(seen))
    failed=Counter()
    missing=Counter()
    deps={}
    sites=set()
    dynamic=set()
    batch={}
    bound={}
    def lower(pc,unit,trace):
        return compile_body(text,'unit'+str(pc),base+start,entry=pc,max_steps=MAX_STEPS,trace=trace,module=unit)
    while pending:
        pc=pending.popleft()
        unit=Unit(roots,iat)
        trace={}
        try:body=lower(pc,unit,trace)
        except Unsupported as exc:
            reason=str(exc) or CODES[trace[next(reversed(trace))]]
            failed[reason]+=1
            if reason=='unlinked import':
                addr=next(reversed(trace))
                pos=addr-base-start
                op=Decoder(64,text[pos:pos+15],ip=addr).decode()
                missing[iat[op.ip_rel_memory_address]]+=1
            continue
        deps[pc]=unit.direct
        if unit.imports:bound[pc]=unit.imports
        if unit.indirect:
            sites.update(unit.indirect)
            dynamic.add(pc)
        for target in sorted(unit.direct):
            if target not in seen and base+start<=target<base+end:
                seen.add(target)
                pending.append(target)
    viable=set(deps)
    while True:
        broken={pc for pc in viable if not deps[pc]<=viable}
        if not broken:break
        viable-=broken
    static=viable-dynamic
    while True:
        broken={pc for pc in static if not deps[pc]<=static}
        if not broken:break
        static-=broken
    stats=dict(roots=len(roots),attempted=len(seen),lowered=len(deps),loweredRoots=len(roots&deps.keys()),
               indirectSites=len(sites),dynamicUnits=len(dynamic),directDependenciesMet=len(viable),
               dynamicWithDirectDeps=len(viable&dynamic),staticOnly=len(static),
               entry='outside .text' if base+ep not in roots else 'lowered' if base+ep in deps else 'unsupported')
    stats["withImports"]=len(viable&bound.keys())
    stats.update(crtTables=len(arrays),crtTargets=len(callbacks),crtViable=len(callbacks&viable))
    print(path.name,stats,failed.most_common(10),flush=True)
    (out/'profile.json').write_text(json.dumps(dict(stats=stats,sha=hashlib.sha256(image).hexdigest(),
        base=base,bound=Counter(sym for pc in viable&bound.keys() for sym in bound[pc]),failed=failed,missingImports=missing,viable=sorted(viable),dynamic=sorted(dynamic),sites=sorted(sites))))
    if limit is None:return
    # Alternate ordinary and indirect units, always including their direct dependencies.
    from itertools import zip_longest
    for pair in zip_longest(sorted(viable&dynamic),sorted(viable-dynamic)):
        for pc in pair:
            if pc is None or pc in batch:continue
            add={pc}
            work=[pc]
            while work:
                new=deps[work.pop()]-add-batch.keys()
                work.extend(new)
                add.update(new)
            if limit and len(add)+len(batch)>limit:continue
            for addr in sorted(add):batch[addr]=None
        if limit and len(batch)>=limit:break
    if not batch:return
    with (out/'blocks.c').open('w') as stream:
        print(HEADER,file=stream)
        class Bodies(dict):
            def values(self):
                for addr in self:yield lower(addr,Unit(roots,iat),{})
        for part in link(Bodies(batch)):print(part,file=stream)
        for addr in batch:print(f'int block{addr-base}(Guest *g){{return run_module(g,{addr}ULL);}}',file=stream)
    (out/'regions.txt').write_text(json.dumps({pc-base:'' for pc in batch}))
    (out/'image.bin').write_bytes(image)
    print('Emitted',len(batch),'units, including',len(dynamic&batch.keys()),'with indirect transfers')

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('exe',type=Path)
    cli.add_argument('tag')
    cli.add_argument('--batch',type=int,default=128,help='0 emits all units with direct dependencies satisfied')
    cli.add_argument('--census',action='store_true',help='Only record the coverage profile without PE or C output')
    cli.add_argument('--verify',action='store_true',help='Compile the sample and compare four data patterns')
    args=cli.parse_args()
    if args.batch<0:cli.error('Batch must be nonnegative')
    if args.census and args.verify:cli.error('Verification requires a compiled sample')
    scan(args.exe,args.tag,None if args.census else args.batch)
    if args.verify:
        from cycle import verify
        verify(args.tag)
