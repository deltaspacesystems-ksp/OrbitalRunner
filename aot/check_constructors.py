"""Compare a closed CRT initializer sequence in isolated x64 and ARM64 emulators."""
import argparse,os,struct,subprocess
from pathlib import Path
import lief,pefile,unicorn as u
from unicorn import arm64_const as A,x86_const as X
from blocks import HEADER,compile_body,import_table
from constructors import constructors
from module_aot import Unit,link
from graph import check_tag

def test(path,tag):
    pe=pefile.PE(str(path),fast_load=True)
    if pe.FILE_HEADER.Machine!=0x8664:raise ValueError('Expected x64')
    iat=import_table(pe)
    image=pe.get_memory_mapped_image()
    base=pe.OPTIONAL_HEADER.ImageBase
    sections={s.Name.rstrip(b'\0'):s for s in pe.sections}
    code=sections[b'.text']
    data=sections[b'.data']
    assert data.Characteristics&0x80000000 and not data.Characteristics&0x20000000
    start=base+code.VirtualAddress
    text=code.get_data()[:code.Misc_VirtualSize]
    ranges={}
    tables=constructors(text,start,image,base,iat,ranges)
    site,= [pc for pc,(name,targets) in tables.items() if name.endswith('!_initterm') and targets]
    lo,hi=ranges[site]
    seq=[pc for pc, in struct.iter_unpack('<Q',image[lo:hi]) if pc]
    units={}
    for pc in sorted(set(seq)):
        unit=Unit(set(seq),iat)
        units[pc]=compile_body(text,'unit'+str(pc),start,entry=pc,max_steps=256,module=unit)
        if unit.direct or unit.indirect or unit.imports:raise ValueError('Only closed initializers supported')
    # A CALL through the standard import with an independent test return address.
    units[4096]=compile_body(bytes.fromhex('ff15fa0f0000 c3'),'unit4096',4096,
                            module=Unit((),{8192:tables[site][0]}))
    d=base+data.VirtualAddress
    n=data.Misc_VirtualSize
    assert d%4096==0 and d+n<=base+len(image)
    out=check_tag(tag)
    out.mkdir(parents=True,exist_ok=False)
    src=out/'init.c'
    obj=out/'init.o'
    binary=out/'init.dylib'
    src.write_text(HEADER+'\n'.join(link(units))+f"""
int check(Guest *g){{
    g->mem=(B*)0x500000ULL;g->base=0x500000;g->size=65536;g->budget=200000;
    g->image=(B*){base}ULL;g->imageBase={base}ULL;g->imageSize={len(image)};
    g->data=(B*){d}ULL;g->dataBase={d}ULL;g->dataSize={n};
    g->r[4]=0x50ff00;g->r[1]={base+lo}ULL;g->r[2]={base+hi}ULL;
    return run_module(g,4096)&&g->r[4]==0x50ff00;
}}
""")
    subprocess.run([os.environ.get('AOT_CLANG','clang'),'-target','arm64-apple-ios17','-O1','-g0',
                    '-ffreestanding','-ffp-contract=off','-fno-stack-protector','-c',str(src),'-o',str(obj)],check=True)
    subprocess.run([os.environ.get('AOT_LD64','ld64.lld'),'-arch','arm64','-platform_version','ios',
                    '17.0','17.0','-dylib',str(obj),'-o',str(binary)],check=True)
    macho=lief.parse(str(binary))
    seg=macho.get_segment('__TEXT')
    arm=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    x=u.Uc(u.UC_ARCH_X86,u.UC_MODE_64)
    stop=0x780000
    for cpu in (x,arm):
        cpu.mem_map(base,(len(image)+4095)&~4095,u.UC_PROT_READ)
        cpu.mem_write(base,image)
        cpu.mem_protect(d,(n+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_WRITE)
        cpu.mem_map(0x500000,65536,u.UC_PROT_READ|u.UC_PROT_WRITE)
    x.mem_protect(start,(len(text)+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
    x.reg_write(X.UC_X86_REG_RCX,base+lo)
    x.reg_write(X.UC_X86_REG_RDX,base+hi)
    for pc in seq:
        x.reg_write(X.UC_X86_REG_RSP,0x50ff00-56)
        x.mem_write(0x50ff00-56,struct.pack('<Q',stop))
        x.emu_start(pc,stop,count=1024)
        assert x.reg_read(X.UC_X86_REG_RIP)==stop and x.reg_read(X.UC_X86_REG_RSP)==0x50ff00-48
    addr=0x300000000
    arm.mem_map(addr,seg.virtual_size,u.UC_PROT_READ|u.UC_PROT_EXEC)
    arm.mem_write(addr,bytes(seg.content))
    arm.mem_map(0x700000,0x80000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    arm.reg_write(A.UC_ARM64_REG_X0,0x700000)
    arm.reg_write(A.UC_ARM64_REG_SP,stop-16)
    arm.reg_write(A.UC_ARM64_REG_LR,stop)
    seen=[]
    targets={addr+macho.get_symbol('_unit'+str(pc)).value:pc for pc in set(seq)}
    def visit(cpu,pc,size,user):
        if pc in targets:seen.append(targets[pc])
    arm.hook_add(u.UC_HOOK_BLOCK,visit)
    arm.emu_start(addr+macho.get_symbol('_check').value,stop,count=10000000)
    assert arm.reg_read(A.UC_ARM64_REG_PC)==stop and arm.reg_read(A.UC_ARM64_REG_X0)==1
    assert seen==seq,(len(seen),len(seq))
    result=x.mem_read(d,n)
    assert result==arm.mem_read(d,n),'Different .data contents'
    changed=sum(a!=b for a,b in zip(result,image[d-base:d-base+n]))
    print('CRT callbacks in order',len(seq),'matched .data bytes',n,'changed',changed)

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('dll',type=Path)
    cli.add_argument('tag')
    args=cli.parse_args()
    test(args.dll,args.tag)
