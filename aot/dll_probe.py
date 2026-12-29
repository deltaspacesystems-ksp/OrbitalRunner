"""Run a DLL's AOT process attach/detach in a bounded ARM64 emulator only."""
import argparse,os,struct,subprocess
from collections import Counter,deque
from pathlib import Path
import lief,pefile,unicorn as u
from unicorn import arm64_const as A
from iced_x86 import Decoder,Mnemonic
from blocks import HEADER,compile_body,import_table,HOST_SERVICES,Unsupported
from graph import CODES,check_tag
from constructors import constructors
from module_aot import Unit,link,bind_slots,PRELUDE

class ProbeUnit(Unit):
    trap_missing=True
    def __init__(self,*args):
        super().__init__(*args)
        self.missing=set()
    def emit(self,name,entry,blocks,returns):
        for pc,ops in blocks.items():
            ops.insert(0,f'log[0]={pc}ULL;')
        return super().emit(name,entry,blocks,returns)

def load_pe(path,delta):
    pe=pefile.PE(str(path),fast_load=True)
    if pe.FILE_HEADER.Machine!=0x8664 or not pe.FILE_HEADER.Characteristics&0x2000:
        raise ValueError('Expected x64 DLL')
    if delta:
        pe.parse_data_directories(directories=[5])
        if not hasattr(pe,'DIRECTORY_ENTRY_BASERELOC'):raise ValueError('No base relocations')
        pe.relocate_image(pe.OPTIONAL_HEADER.ImageBase+delta)
    return pe

def lower(path,pe,exports,seeds):

    slots=import_table(pe)
    image=pe.get_memory_mapped_image()
    base=pe.OPTIONAL_HEADER.ImageBase
    relocated=bytearray(image)
    for va,name in list(slots.items()):
        if name in exports:
            if not base<=va<=base+len(image)-8:raise ValueError('Bad IAT')
            struct.pack_into('<Q',relocated,va-base,exports[name])
            del slots[va]
    image=bytes(relocated)
    ep=base+pe.OPTIONAL_HEADER.AddressOfEntryPoint
    sections={s.Name.rstrip(b'\0'):s for s in pe.sections}
    code=sections[b'.text']
    data=sections[b'.data']
    ro=sections[b'.rdata']
    assert data.Characteristics&0x80000000 and not data.Characteristics&0x20000000
    start=base+code.VirtualAddress
    text=code.get_data()[:code.Misc_VirtualSize]
    assert start<=ep<start+len(text)
    table=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    roots={base+a for a,b,_ in struct.iter_unpack('<III',pe.get_data(table.VirtualAddress,table.Size))
           if start<=base+a<base+b<=start+len(text)}
    ranges={}
    arrays=constructors(text,start,image,base,slots,ranges)
    callbacks={pc for name,targets in arrays.values() for pc in targets}
    expected=[]
    for pc in sorted(arrays,key=lambda pc:not arrays[pc][0].endswith('!_initterm_e')):
        lo,hi=ranges[pc]
        expected.extend(p for p, in struct.iter_unpack('<Q',image[lo:hi]) if p)
    units={}
    errors={}
    unbound=set()
    pending=deque([ep,*sorted(callbacks),*sorted(seeds)])
    while pending:
        pc=pending.popleft()
        if pc in units or pc in errors:continue
        if not start<=pc<start+len(text):
            errors[pc]='outside .text'
            continue
        unit=ProbeUnit(roots,slots)
        trace={}
        try:
            units[pc]=compile_body(text,'unit'+str(pc),start,entry=pc,max_steps=1024,trace=trace,module=unit)
        except Unsupported as exc:
            last=next(reversed(trace))
            reason=str(exc) or CODES[trace[last]]
            if reason=='unlinked import':
                i=Decoder(64,text[last-start:last-start+15],ip=last).decode()
                reason=slots[i.ip_rel_memory_address]
            errors[pc]=reason
        unbound.update(unit.missing)
        # Destructors passed to the CRT often have no direct CALL edge.
        for at in trace:
            i=Decoder(64,text[at-start:at-start+15],ip=at).decode()
            if i.mnemonic==Mnemonic.LEA and i.is_ip_rel_memory_operand:
                target=i.ip_rel_memory_address
                if start<=target<start+len(text):pending.append(target)
                pos=target-base
                if ro.VirtualAddress<=pos<ro.VirtualAddress+ro.Misc_VirtualSize and not pos%8:
                    for j in range(16):
                        if pos+8>min(len(image),ro.VirtualAddress+ro.Misc_VirtualSize):break
                        fn=struct.unpack_from('<Q',image,pos)[0]
                        if not start<=fn<start+len(text):break
                        pending.append(fn)
                        pos+=8
            if at in unit.indirect and i.is_ip_rel_memory_operand:
                pos=i.ip_rel_memory_address-base
                if 0<=pos<=len(image)-8:
                    target=struct.unpack_from('<Q',image,pos)[0]
                    if start<=target<start+len(text):pending.append(target)
        pending.extend(sorted(unit.direct))
    print('Lowered',len(units),'constructors',len(callbacks),'unavailable',Counter(errors.values()),
          'unbound imports with stop guards',len(unbound),flush=True)
    if ep not in units:raise ValueError(errors[ep])
    image,imports=bind_slots(image,base,slots,units)
    d=base+data.VirtualAddress
    n=data.Misc_VirtualSize
    assert d%4096==0 and d+n<=base+len(image)
    tls='0,0,0,0'
    if pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size:
        pe.parse_data_directories(directories=[9])
        desc=pe.DIRECTORY_ENTRY_TLS.struct
        begin=desc.StartAddressOfRawData
        end=desc.EndAddressOfRawData
        if not base<=begin<=end<=base+len(image) or end-begin+desc.SizeOfZeroFill>0x8000:
            raise ValueError('Unsupported TLS template')
        if desc.AddressOfCallBacks and pe.get_qword_at_rva(desc.AddressOfCallBacks-base)!=0:
            raise ValueError('Static TLS callbacks not yet supported')
        tls=f'{begin}ULL,{end-begin},{desc.SizeOfZeroFill},{desc.AddressOfIndex}ULL'
    from types import SimpleNamespace
    return SimpleNamespace(path=path,units=units,base=base,ep=ep,d=d,n=n,image=image,tls=tls,
                           expected=expected,errors=errors,slots=slots,start=start,text=text)

def generate(path,out,dependency=None,reuse=None):
    paths=[*(dependency or []),path]
    if len(paths)>16 or len({p.name.lower() for p in paths})!=len(paths):
        raise ValueError('Provide up to 16 distinct modules in dependency order')
    loaded=[(p,load_pe(p,(j+1)*0x4000000 if p!=path else 0)) for j,p in enumerate(paths)]
    wanted=set()
    for _,pe in loaded:wanted.update(import_table(pe).values())
    modules=[]
    exports={}
    for file,pe in loaded:
        pe.parse_data_directories(directories=[0])
        public={}
        directory=getattr(pe,'DIRECTORY_ENTRY_EXPORT',None)
        for sym in directory.symbols if directory else ():
            if sym.forwarder:continue
            names=['#'+str(sym.ordinal)]
            if sym.name:names.append(sym.name.decode('ascii'))
            for name in names:
                symbol=file.name.lower()+'!'+name
                if symbol in wanted:public[symbol]=pe.OPTIONAL_HEADER.ImageBase+sym.address
        print(file.name,flush=True)
        modules.append(lower(file,pe,exports,set(public.values())))
        exports.update(public)
    units={}
    errors={}
    for mod in modules:
        if units.keys()&mod.units.keys():raise ValueError('Overlapping entry points')
        units.update(mod.units);errors.update(mod.errors)
    print('Bound external symbols',len(exports),'compiled',len(set(exports.values())&units.keys()))
    # Deterministic clock and IDs are test inputs, not an iOS service implementation.
    fixed={'GetSystemTimeAsFileTime':'return store_guest(g,g->r[1],134000000000000000ULL,8);',
           'InitializeConditionVariable':'return store_guest(g,g->r[1],0,8);',
           'QueryPerformanceCounter':'g->r[0]=1;return store_guest(g,g->r[1],345678901ULL,8);',
           'QueryPerformanceFrequency':'g->r[0]=1;return store_guest(g,g->r[1],1000000000ULL,8);',
           'GetCurrentProcessId':'g->r[0]=100;return 1;',
           'GetCurrentThreadId':'g->r[0]=g->tid;return 1;',
           'TlsAlloc':'''for(W i=0;i<16;i++)if(!g->generation[i]){
               g->generation[i]=1;g->tls[i]=0;g->r[0]=i;return 1;}
               g->error=8;g->r[0]=0xffffffffu;return 1;''',
           'TlsGetValue':'''if(index>=16||!g->generation[index]){g->error=87;g->r[0]=0;return 1;}
               g->error=0;g->r[0]=g->tls[index];return 1;''',
           'TlsSetValue':'''if(index>=16||!g->generation[index]){g->error=87;g->r[0]=0;return 1;}
               g->tls[index]=g->r[2];g->r[0]=1;return 1;''',
           'TlsFree':'''if(index>=16||!g->generation[index]){g->error=87;g->r[0]=0;return 1;}
               g->generation[index]=0;g->r[0]=1;return 1;'''}
    services=''.join(f'case {HOST_SERVICES.index(fn)+1}:{body}' for fn,body in fixed.items())
    # Keep compiler memory bounded when linking thousands of translated functions.
    preamble=HEADER+'\n#define log ((volatile U *)0x701000ULL)\n'
    objects=[]
    def compile_part(name,code):
        src=out/(name+'.c')
        obj=src.with_suffix('.o')
        src.write_text(code)
        if reuse and (reuse/src.name).is_file() and (reuse/obj.name).is_file():
            if (reuse/src.name).read_bytes()==src.read_bytes():
                import shutil
                shutil.copyfile(reuse/obj.name,obj)
                objects.append(str(obj))
                return
        subprocess.run([os.environ.get('AOT_CLANG','clang'),'-target','arm64-apple-ios17','-O0','-g0',
                        '-ffreestanding','-ffp-contract=off','-fno-stack-protector','-c',str(src),'-o',str(obj)],check=True)
        objects.append(str(obj))
    signatures={}
    part=[]
    size=0
    for pc,body in units.items():
        signatures[pc]=f'int unit{pc}(Guest *,Flight *,U);'
        part.append(body.replace('static __attribute__((noinline))','__attribute__((noinline))',1))
        size+=len(body)
        if size>=800000 or len(part)>=256:
            compile_part('unit'+str(len(objects)),preamble+PRELUDE+'\n'.join(part))
            part=[];size=0
    if part:compile_part('unit'+str(len(objects)),preamble+PRELUDE+'\n'.join(part))
    source='\n'.join(link(signatures,dense=True)).replace('if(!compiled(f.next))return 0;',
        'if(!compiled(f.next)){log[1]=f.next;return 0;}')
    source=source.replace('if(!compiled(target)||','if(!compiled(target)){log[1]=target;return 0;}if(')
    source=source.replace('entry=target;resume=0;', '''
        if(!c->once&&!c->exitIndex){
            if(log[7]>=8192)return 0;
            ((volatile U *)0x710000ULL)[log[7]++]=target;
        }
        entry=target;resume=0;''')
    program=(preamble+Path(__file__).with_name('loader.h').read_text()+source+f"""
static int clocks(Guest *g,W id){{W index=(W)g->r[1];switch(id){{{services}default:log[2]=id;return 0;}}}}
void *memcpy(void *dst,const void *src,unsigned long n){{
    volatile B *d=dst;const B *s=src;while(n--)*d++=*s++;return dst;
}}
void *memset(void *dst,int value,unsigned long n){{
    volatile B *d=dst;while(n--)*d++=(B)value;return dst;
}}
""")
    for idx,mod in enumerate(modules):
        base,ep,image,d,n,tls=mod.base,mod.ep,mod.image,mod.d,mod.n,mod.tls
        state=0x800000+idx*0x10000
        arena=0x1000000+idx*0x40000
        parent=state-0x10000 if idx else 0
        program+=f"""
int check{idx}(Guest *g,U attach){{
    AotImage *m=(AotImage*){state+0x3000};
    if(attach){{
        g->base={arena};g->dependency=(Guest*){parent};g->mem=(B*)g->base;g->size=0x40000;
        g->image=(B*){base}ULL;g->imageBase={base}ULL;g->imageSize={len(image)};
        g->data=(B*){d}ULL;g->dataBase={d}ULL;g->dataSize={n};
        g->tid=1;g->service=clocks;g->crt=(ModuleCRT*){state+0x5000};
        *m=(AotImage){{{ep}ULL,{tls},0}};
        if(!prepare_image(g,m,(const char*){state+0x4000}))return 0;
    }}
    g->budget=200000;
    for(W i=0;i<16;i++){{
        if((0xf0e8u>>i)&1)g->r[i]=0x12340000ULL+i;
        if(i>=6)g->v[i][0]=(V){{i,i+1,i+2,i+3}};
    }}
    int ok=image_event(g,m,(W)attach,run_module);
    for(W i=0;i<16;i++){{
        if(((0xf0e8u>>i)&1)&&g->r[i]!=0x12340000ULL+i)log[6]|=1ULL<<i;
        if(i>=6)for(W j=0;j<4;j++)if(g->v[i][0][j]!=i+j)log[6]|=1ULL<<(i+16);
    }}
    log[3]=g->r[0];log[4]=g->r[4];log[5]=200000-g->budget;
    for(W i=0;i<CRT_SLOTS;i++)if(g->crt->length[i])log[8]++;
    for(W i=0;i<4;i++)log[9]+=g->crt->used[i];
    return ok&&g->r[4]=={arena+0x3ffb8}&&(W)g->r[0]!=0;
}}
"""
    compile_part('probe',program)
    binary=out/'probe.dylib'
    subprocess.run([os.environ.get('AOT_LD64','ld64.lld'),'-arch','arm64','-platform_version','ios',
                    '17.0','17.0','-dylib',*objects,'-o',str(binary)],check=True)
    macho=lief.parse(str(binary))
    seg=macho.get_segment('__TEXT')
    arm=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    for idx,mod in enumerate(modules):
        arm.mem_map(mod.base,(len(mod.image)+4095)&~4095,u.UC_PROT_READ)
        arm.mem_write(mod.base,mod.image)
        arm.mem_protect(mod.d,(mod.n+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_WRITE)
        arm.mem_map(0x1000000+idx*0x40000,0x40000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        arm.mem_map(0x800000+idx*0x10000,0x10000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        arm.mem_write(0x804000+idx*0x10000,('C:\\app\\'+mod.path.name).encode('ascii')+b'\0')
    addr=0x300000000
    arm.mem_map(addr,seg.virtual_size,u.UC_PROT_READ|u.UC_PROT_EXEC)
    arm.mem_write(addr,bytes(seg.content))
    arm.mem_map(0x700000,0x80000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    stop=0x780000
    by_pc={addr+macho.get_symbol('_unit'+str(pc)).value:pc for pc in set(exports.values())&units.keys()}
    calls=Counter()
    def track(cpu,pc,size,user):
        if pc in by_pc:calls[by_pc[pc]]+=1
    if by_pc:arm.hook_add(u.UC_HOOK_BLOCK,track)
    order=list(range(len(modules)))
    for idx,attach in [(j,1) for j in order]+[(j,0) for j in reversed(order)]:
        mod=modules[idx]
        expected=mod.expected
        print(mod.path.name,end=' ')
        arm.mem_write(0x701000,bytes(80))
        arm.reg_write(A.UC_ARM64_REG_X0,0x800000+idx*0x10000)
        arm.reg_write(A.UC_ARM64_REG_X1,attach)
        arm.reg_write(A.UC_ARM64_REG_SP,stop-16)
        arm.reg_write(A.UC_ARM64_REG_LR,stop)
        arm.emu_start(addr+macho.get_symbol('_check'+str(idx)).value,stop,count=120000000)
        assert arm.reg_read(A.UC_ARM64_REG_PC)==stop,'Emulated ARM64 instruction limit reached'
        last,missing,service,result,sp,steps=struct.unpack('<6Q',arm.mem_read(0x701000,48))
        ok=arm.reg_read(A.UC_ARM64_REG_X0)
        changed=struct.unpack('<Q',arm.mem_read(0x701030,8))[0]
        count=struct.unpack('<Q',arm.mem_read(0x701038,8))[0]
        print('heap slots, exit registrations',struct.unpack('<2Q',arm.mem_read(0x701040,16)),end=' ')
        seen=list(struct.unpack(f'<{count}Q',arm.mem_read(0x710000,8*count))) if count else []
        print('attach' if attach else 'detach','success',ok,'steps',steps,'callbacks',len(seen),'stack restored',sp==0x103ffb8+idx*0x40000,'ABI mismatches',hex(changed))
        if ok:
            assert not changed,'Win64 nonvolatile register changed'
            if attach:assert seen==expected,(len(seen),len(expected))
        if not ok:
            arg=struct.unpack('<Q',arm.mem_read(0x800008+idx*0x10000,8))[0]
            print('Guest argument',hex(arg),'image base',hex(mod.base),'data',hex(mod.d),mod.n)
            if mod.d<=arg<=mod.d+mod.n-40:
                print('Data offset',arg-mod.d,'alignment',arg%8,'lock owner',struct.unpack('<Q',arm.mem_read(arg+16,8))[0])
            origin=next((m for m in modules if m.base<=last<m.base+len(m.image)),mod)
            slots,base,image,start,text=origin.slots,origin.base,origin.image,origin.start,origin.text
            if missing:
                print('Missing internal target RVA' if start<=missing<start+len(text) else 'Outside code',
                      hex(missing-base) if start<=missing<start+len(text) else '')
            i=Decoder(64,image[last-base:last-base+15],ip=last).decode()
            print('Stopped at',CODES[i.code],slots.get(i.ip_rel_memory_address,''),'reason',errors.get(missing,'unknown target' if missing else 'runtime guard'),
                  'service',service,'RVA',hex(last-base))
            raise SystemExit(1)

    if dependency:print('Distinct external functions visited',len(calls))
if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('dll',type=Path)
    cli.add_argument('tag')
    cli.add_argument('--dependency',type=Path,action='append')
    cli.add_argument('--reuse',help='Reuse objects with byte-identical C from a trusted local run')
    args=cli.parse_args()
    out=check_tag(args.tag)
    out.mkdir(parents=True,exist_ok=False)
    generate(args.dll,out,args.dependency,check_tag(args.reuse) if args.reuse else None)
