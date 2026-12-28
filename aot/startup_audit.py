"""Report static startup dependencies and the first rejection per translated unit."""
import sys,struct,json
from collections import Counter,deque
from pathlib import Path
import pefile
from iced_x86 import Decoder
from graph import CODES
from constructors import constructors
from module_aot import Unit,compile_body,Unsupported

def inspect(path):
    pe=pefile.PE(str(path),fast_load=True)
    if pe.FILE_HEADER.Machine!=0x8664:raise ValueError('Expected x64')
    from blocks import import_table
    slots=import_table(pe)
    bound=Counter()
    base=pe.OPTIONAL_HEADER.ImageBase
    ep=pe.OPTIONAL_HEADER.AddressOfEntryPoint
    section=pe.get_section_by_rva(ep)
    result=dict(file=path.name,imports=len(slots),entrySection=section.Name.rstrip(b'\0').decode() if section else None)
    if result['entrySection']!='.text':
        result['status']='no .text entry'
        return result
    data=section.get_data()[:section.Misc_VirtualSize]
    start=base+section.VirtualAddress
    arrays=constructors(data,start,pe.get_memory_mapped_image(),base,slots)
    callbacks=set()
    table=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    roots={base+a for a,b,_ in struct.iter_unpack('<III',pe.get_data(table.VirtualAddress,table.Size))
           if start<=base+a<base+b<=start+len(data)}
    roots.add(base+ep)
    pending=deque([base+ep])
    seen=set(pending)
    failures=Counter()
    sites=set()
    accepted=0
    while pending and accepted+sum(failures.values())<2048:
        pc=pending.popleft()
        if not start<=pc<start+len(data):
            failures['outside .text']+=1
            continue
        unit=Unit(roots,slots)
        trace={}
        try:
            compile_body(data,'check',start,entry=pc,max_steps=1024,trace=trace,module=unit)
            accepted+=1
        except Unsupported as exc:
            last=next(reversed(trace))
            why=str(exc) or CODES[trace[last]]
            if why=='unlinked import':
                ins=Decoder(64,data[last-start:last-start+15],ip=last).decode()
                why=slots[ins.ip_rel_memory_address]
            failures[why]+=1
        bound.update(unit.imports)
        sites.update(unit.indirect)
        for site in arrays.keys()&trace.keys():
            callbacks.update(arrays[site][1])
            unit.direct.update(arrays[site][1])
        for target in sorted(unit.direct-seen):
            pending.append(target)
            seen.add(target)
    result.update(lowered=accepted,indirectSites=len(sites),boundImports=bound,firstFailures=failures,
                  pending=len(pending),crtTables=len(arrays),crtTargetsReached=len(callbacks))
    return result

if __name__=='__main__':
    for name in sys.argv[1:]:
        print(json.dumps(inspect(Path(name))))
