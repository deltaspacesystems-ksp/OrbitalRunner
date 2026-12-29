"""Resumable census. Lower units in parallel within a time limit, keep results on
disk, then let module_scan.py build its normal profile from the cached results.
Usage: scan_parts.py EXE CACHE_DIR SECONDS   (repeat until it prints complete)
       scan_parts.py EXE CACHE_DIR --profile TAG"""
import pickle,struct,sys,time
from multiprocessing import Process
from pathlib import Path
import pefile
import module_scan as ms
from blocks import import_table

exe,cache=Path(sys.argv[1]),Path(sys.argv[2])
JOBS=4

def load():
    done={}
    for path in cache.glob('*.pkl'):
        with path.open('rb') as f:
            while True:
                try:done.update(pickle.load(f))
                except (EOFError,pickle.UnpicklingError):break
    return done

def lower(text,start,pc,roots,iat):
    unit=ms.Unit(roots,iat)
    trace={}
    try:ms.compile_body(text,'unit'+str(pc),start,entry=pc,max_steps=ms.MAX_STEPS,trace=trace,module=unit)
    except ms.Unsupported as exc:return (str(exc),next(reversed(trace),None),trace.get(next(reversed(trace),None)))
    return unit.direct,unit.imports,unit.indirect

def setup():
    pe=pefile.PE(str(exe),fast_load=True)
    iat=import_table(pe)
    base=pe.OPTIONAL_HEADER.ImageBase
    image=pe.get_memory_mapped_image()
    s=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text' and s.Characteristics&0x20000000)
    start=s.VirtualAddress
    end=start+min(s.Misc_VirtualSize,s.SizeOfRawData)
    text=image[start:end]
    table=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    roots={base+a for a,b,_ in struct.iter_unpack('<III',pe.get_data(table.VirtualAddress,table.Size)) if start<=a<b<=end}
    ep=pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if start<=ep<end:roots.add(base+ep)
    arrays=ms.constructors(text,base+start,image,base,iat)
    callbacks={pc for _,t in arrays.values() for pc in t if base+start<=pc<base+end}
    return text,base+start,base+end,roots,iat,roots|callbacks

def work(j,todo,deadline,ctx):
    text,start,end,roots,iat,_=ctx
    with (cache/f'{time.time_ns()}-{j}.pkl').open('wb') as f:
        for at in range(0,len(todo),200):
            if time.time()>deadline:return
            pickle.dump({pc:lower(text,start,pc,roots,iat) for pc in todo[at:at+200]},f)
            f.flush()

if __name__=='__main__':
    cache.mkdir(parents=True,exist_ok=True)
    done=load()
    if sys.argv[3]=='--profile':
        from iced_x86 import Code
        def cached(text,name,start,entry,max_steps,trace,module):
            r=done[entry]
            if isinstance(r[0],str):
                if r[1] is not None:trace[r[1]]=r[2]
                raise ms.Unsupported(r[0])
            module.direct,module.imports,module.indirect=r
            return ''
        ms.compile_body=cached
        ms.scan(exe,sys.argv[4],None)
        sys.exit()
    deadline=time.time()+float(sys.argv[3])
    ctx=setup()
    while True:
        want=set(ctx[5])
        for r in done.values():
            if not isinstance(r[0],str):want|={t for t in r[0] if ctx[1]<=t<ctx[2]}
        todo=sorted(want-done.keys())
        print('units',len(want),'left',len(todo),flush=True)
        if not todo:print('complete');break
        if time.time()>deadline:break
        jobs=[Process(target=work,args=(j,todo[j::JOBS],deadline,ctx)) for j in range(JOBS)]
        for p in jobs:p.start()
        for p in jobs:p.join()
        assert not any(p.exitcode for p in jobs)
        done=load()
