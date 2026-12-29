"""Private static DLL coverage. Follow named/ordinal imports in load order.
Measure closure over direct and resolved IAT edges, without executing a DLL.
"""
import argparse
from collections import Counter, deque
import json
from pathlib import Path
import struct
from iced_x86 import Decoder, Mnemonic
from blocks import compile_body, import_table, Unsupported
from constructors import constructors
from dll_probe import load_pe
from graph import CODES, check_tag
from module_aot import Unit


def census(paths):
    if len(paths)>16 or len({p.name.lower() for p in paths})!=len(paths):
        raise ValueError('Provide up to 16 distinct modules in dependency order')
    loaded=[(p,load_pe(p,(j+1)*0x4000000 if p!=paths[-1] else 0)) for j,p in enumerate(paths)]
    tables=[import_table(pe) for _,pe in loaded]
    wanted={name for table in tables for name in table.values()}
    exports={}
    viable=set()
    spans=[]
    report={}
    for (path,pe),slots in zip(loaded,tables):
        base=pe.OPTIONAL_HEADER.ImageBase
        limit=base+pe.OPTIONAL_HEADER.SizeOfImage
        if any(lo<limit and base<hi for lo,hi in spans):
            raise ValueError('Overlapping module addresses')
        spans.append((base,limit))
        pe.parse_data_directories(directories=[0])
        public={}
        for sym in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',()):
            if sym.forwarder:continue
            names=['#'+str(sym.ordinal)]
            if sym.name:names.append(sym.name.decode('ascii'))
            for name in names:
                key=path.name.lower()+'!'+name
                if key in wanted:public[key]=base+sym.address
        section=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text' and s.Characteristics&0x20000000)
        start=base+section.VirtualAddress
        text=section.get_data()[:section.Misc_VirtualSize]
        end=start+len(text)
        table=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        roots={base+a for a,b,_ in struct.iter_unpack('<III',pe.get_data(table.VirtualAddress,table.Size))
               if start<=base+a<base+b<=end}
        ep=base+pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if start<=ep<end:roots.add(ep)
        arrays=constructors(text,start,pe.get_memory_mapped_image(),base,slots)
        callbacks={pc for _,targets in arrays.values() for pc in targets if start<=pc<end}
        seen=roots|callbacks|{pc for pc in public.values() if start<=pc<end}
        pending=deque(sorted(seen))
        iat={slot:name for slot,name in slots.items() if name not in exports}
        linked={slot:exports[name] for slot,name in slots.items() if name in exports}
        deps={}
        failed=Counter()
        missing=Counter()
        dynamic=set()
        while pending:
            pc=pending.popleft()
            unit=Unit(roots,iat)
            trace={}
            try:
                compile_body(text,'unit'+str(pc),start,entry=pc,max_steps=1024,trace=trace,module=unit)
            except Unsupported as exc:
                reason=str(exc) or CODES[trace[next(reversed(trace))]]
                failed[reason]+=1
                if reason=='unlinked import':
                    at=next(reversed(trace))
                    op=Decoder(64,text[at-start:at-start+15],ip=at).decode()
                    missing[iat[op.ip_rel_memory_address]]+=1
                continue
            deps[pc]=unit.direct
            for at in unit.indirect:
                op=Decoder(64,text[at-start:at-start+15],ip=at).decode()
                if (op.mnemonic in (Mnemonic.CALL,Mnemonic.JMP) and op.is_ip_rel_memory_operand
                        and op.ip_rel_memory_address in linked):
                    deps[pc].add(linked[op.ip_rel_memory_address])
                else:dynamic.add(pc)
            for dst in deps[pc]:
                if start<=dst<end and dst not in seen:
                    seen.add(dst)
                    pending.append(dst)
        valid=set(deps)
        while True:
            available=valid|viable
            broken={pc for pc in valid if not deps[pc]<=available}
            if not broken:break
            valid-=broken
        viable.update(valid)
        exports.update(public)
        stats=dict(attempted=len(seen),lowered=len(deps),directDependenciesMet=len(valid),
                   dynamicAmongViable=len(dynamic&valid),linkedSlots=len(linked))
        report[path.name]=dict(stats=stats,failed=failed,missingImports=missing)
        print(path.name,stats,flush=True)
    return report


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('dll',type=Path)
    cli.add_argument('--dependency',type=Path,action='append',default=[])
    cli.add_argument('tag')
    args=cli.parse_args()
    out=check_tag(args.tag)
    out.mkdir(parents=True,exist_ok=False)
    report=census([*args.dependency,args.dll])
    (out/'coverage.json').write_text(json.dumps(report,indent=2))
    print('Total',dict(sum((Counter(v['stats']) for v in report.values()),Counter())))
