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
from module_aot import Unit,link,bind_slots

class ProbeUnit(Unit):
    trap_missing=True
    def __init__(self,*args):
        super().__init__(*args)
        self.missing=set()
    def emit(self,name,entry,blocks,returns):
        for pc,ops in blocks.items():
            ops.insert(0,f'log[0]={pc}ULL;')
        return super().emit(name,entry,blocks,returns)

def generate(path,out):
    pe=pefile.PE(str(path),fast_load=True)
    if pe.FILE_HEADER.Machine!=0x8664 or not pe.FILE_HEADER.Characteristics&0x2000:
        raise ValueError('Expected x64 DLL')
    slots=import_table(pe)
    image=pe.get_memory_mapped_image()
    base=pe.OPTIONAL_HEADER.ImageBase
    ep=base+pe.OPTIONAL_HEADER.AddressOfEntryPoint
    sections={s.Name.rstrip(b'\0'):s for s in pe.sections}
    code=sections[b'.text']
    data=sections[b'.data']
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
    pending=deque([ep,*sorted(callbacks)])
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
    # Deterministic clock and IDs are test inputs, not an iOS service implementation.
    fixed={'GetSystemTimeAsFileTime':'return store_guest(g,g->r[1],134000000000000000ULL,8);',
           'QueryPerformanceCounter':'g->r[0]=1;return store_guest(g,g->r[1],345678901ULL,8);',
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
    source='\n'.join(link(units)).replace('if(!compiled(f.next))return 0;',
        'if(!compiled(f.next)){log[1]=f.next;return 0;}')
    source=source.replace('if(!compiled(target)||','if(!compiled(target)){log[1]=target;return 0;}if(')
    source=source.replace('entry=target;resume=0;', '''
        if(!c->once&&!c->exitIndex){
            if(log[7]>=8192)return 0;
            ((volatile U *)0x710000ULL)[log[7]++]=target;
        }
        entry=target;resume=0;''')
    src=out/'probe.c'
    src.write_text(HEADER+Path(__file__).with_name('loader.h').read_text()+'\n#define log ((volatile U *)0x701000ULL)\n'+source+f"""
static int clocks(Guest *g,W id){{W index=(W)g->r[1];switch(id){{{services}default:log[2]=id;return 0;}}}}
int check(Guest *g,U attach){{
    AotImage *m=(AotImage*)0x703000;
    if(attach){{
        g->base=0x500000;g->mem=(B*)g->base;g->size=0x40000;
        g->image=(B*){base}ULL;g->imageBase={base}ULL;g->imageSize={len(image)};
        g->data=(B*){d}ULL;g->dataBase={d}ULL;g->dataSize={n};
        g->tid=1;g->service=clocks;g->crt=(ModuleCRT*)0x702000;
        *m=(AotImage){{{ep}ULL,{tls},0}};
        if(!prepare_image(g,m,(const char*)0x704000))return 0;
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
    return ok&&g->r[4]==0x53ffb8&&(W)g->r[0]!=0;
}}
""")
    obj=out/'probe.o'
    binary=out/'probe.dylib'
    subprocess.run([os.environ.get('AOT_CLANG','clang'),'-target','arm64-apple-ios17','-O1','-g0',
                    '-ffreestanding','-ffp-contract=off','-fno-stack-protector','-c',str(src),'-o',str(obj)],check=True)
    subprocess.run([os.environ.get('AOT_LD64','ld64.lld'),'-arch','arm64','-platform_version','ios',
                    '17.0','17.0','-dylib',str(obj),'-o',str(binary)],check=True)
    macho=lief.parse(str(binary))
    seg=macho.get_segment('__TEXT')
    arm=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    arm.mem_map(base,(len(image)+4095)&~4095,u.UC_PROT_READ)
    arm.mem_write(base,image)
    arm.mem_protect(d,(n+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_WRITE)
    arm.mem_map(0x500000,0x40000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    addr=0x300000000
    arm.mem_map(addr,seg.virtual_size,u.UC_PROT_READ|u.UC_PROT_EXEC)
    arm.mem_write(addr,bytes(seg.content))
    arm.mem_map(0x700000,0x80000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    arm.mem_write(0x704000,('C:\\app\\'+path.name).encode('ascii')+b'\0')
    stop=0x780000
    for attach in (1,0):
        arm.mem_write(0x701000,bytes(64))
        arm.reg_write(A.UC_ARM64_REG_X0,0x700000)
        arm.reg_write(A.UC_ARM64_REG_X1,attach)
        arm.reg_write(A.UC_ARM64_REG_SP,stop-16)
        arm.reg_write(A.UC_ARM64_REG_LR,stop)
        arm.emu_start(addr+macho.get_symbol('_check').value,stop,count=20000000)
        assert arm.reg_read(A.UC_ARM64_REG_PC)==stop
        last,missing,service,result,sp,steps=struct.unpack('<6Q',arm.mem_read(0x701000,48))
        ok=arm.reg_read(A.UC_ARM64_REG_X0)
        changed=struct.unpack('<Q',arm.mem_read(0x701030,8))[0]
        count=struct.unpack('<Q',arm.mem_read(0x701038,8))[0]
        seen=list(struct.unpack(f'<{count}Q',arm.mem_read(0x710000,8*count))) if count else []
        print('attach' if attach else 'detach','success',ok,'steps',steps,'callbacks',len(seen),'stack restored',sp==0x53ffb8,'ABI mismatches',hex(changed))
        if ok:
            assert not changed,'Win64 nonvolatile register changed'
            if attach:assert seen==expected,(len(seen),len(expected))
        if not ok:
            if missing:
                print('Missing internal target RVA' if start<=missing<start+len(text) else 'Outside code',
                      hex(missing-base) if start<=missing<start+len(text) else '')
            i=Decoder(64,image[last-base:last-base+15],ip=last).decode()
            print('Stopped at',CODES[i.code],slots.get(i.ip_rel_memory_address,''),'reason',errors.get(missing,'unknown target' if missing else 'runtime guard'),
                  'service',service,'RVA',hex(last-base))
            raise SystemExit(1)

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('dll',type=Path)
    cli.add_argument('tag')
    args=cli.parse_args()
    out=check_tag(args.tag)
    out.mkdir(parents=True,exist_ok=False)
    generate(args.dll,out)
