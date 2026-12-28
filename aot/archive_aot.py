"""Build a private ARM64 archive of all directly linkable units in a module profile."""
import argparse,hashlib,json,struct,subprocess,os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pefile
from graph import check_tag
from module_aot import Unit,compile_body,HEADER,PRELUDE,LOOP

def build(path,tag,output,clang=None):
    info=json.loads((check_tag(tag)/'profile.json').read_text())
    pe=pefile.PE(str(path),fast_load=True)
    raw=pe.get_memory_mapped_image()
    if hashlib.sha256(raw).hexdigest()!=info['sha']:raise ValueError('Different PE')
    base=pe.OPTIONAL_HEADER.ImageBase
    s=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text' and s.Characteristics&0x20000000)
    start=s.VirtualAddress
    end=start+min(s.Misc_VirtualSize,s.SizeOfRawData)
    text=raw[start:end]
    table=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    roots={base+a for a,b,_ in struct.iter_unpack('<III',pe.get_data(table.VirtualAddress,table.Size))
           if start<=a<b<=end}
    ep=pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if start<=ep<end:roots.add(base+ep)
    pe.parse_data_directories(directories=[1])
    iat={i.address for dll in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) for i in dll.imports}
    addresses=sorted(set(info['viable']))
    viable=set(addresses)
    if not viable:raise ValueError('No viable units')
    out=check_tag(output)
    out.mkdir(parents=True,exist_ok=False)
    zig=Path('.tools')/'ziglang'/('zig.exe' if os.name=='nt' else 'zig')
    compiler=[clang] if clang else [str(zig),'cc']
    def compile_c(name,body):
        src=out/(name+'.c')
        obj=src.with_suffix('.o')
        src.write_text(HEADER+PRELUDE+body)
        subprocess.run([*compiler,'-target','arm64-apple-ios17' if clang else 'aarch64-ios','-O0','-g0','-ffp-contract=off',
                        '-ffreestanding','-fno-stack-protector','-c',str(src),'-o',str(obj)],check=True)
        if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise ValueError('Not ARM64 Mach-O')
        return obj
    width=256
    parts=range((len(addresses)+width-1)//width)
    def shard(n):
        group=addresses[n*width:(n+1)*width]
        lines=[]
        for pc in group:
            unit=Unit(roots,iat)
            lines.append(compile_body(text,'unit'+str(pc),base+start,entry=pc,max_steps=1024,module=unit))
            if not unit.direct<=viable:raise ValueError('Rebuild stale profile')
        lines.append(f'int part{n}(Guest *g,Flight *f,U pc,U resume){{switch(pc){{')
        lines.extend(f'case {pc}ULL:return unit{pc}(g,f,resume);' for pc in group)
        lines.append('default:return 0;}}')
        return compile_c('part'+str(n),'\n'.join(lines))
    lines=[f'int part{n}(Guest *,Flight *,U,U);' for n in parts]
    lines+=['static const U entries[]={',','.join(str(pc)+'ULL' for pc in addresses),'};',
            'static W find_entry(U pc){W lo=0,hi=sizeof(entries)/sizeof(U);',
            'while(lo<hi){W mid=lo+(hi-lo)/2;if(entries[mid]==pc)return mid;',
            'if(entries[mid]<pc)lo=mid+1;else hi=mid;}return ~0u;}',
            'static int compiled(U pc){return find_entry(pc)!=~0u;}',
            'static int step_unit(Guest *g,Flight *f,U pc,U resume){',
            f'switch(find_entry(pc)/{width}){{']
    lines.extend(f'case {n}:return part{n}(g,f,pc,resume);' for n in parts)
    lines+=['default:return 0;}}','int run_module(Guest *g,U entry){',LOOP]
    objects=[compile_c('dispatch','\n'.join(lines))]
    with ThreadPoolExecutor(max_workers=3) as pool:
        for i,obj in enumerate(pool.map(shard,parts),1):
            objects.append(obj)
            if i%20==0:print(i,'/',len(parts),flush=True)
    dest=out/'module.a'
    subprocess.run([str(zig),'ar','rcs',str(dest),*map(str,objects)],check=True)
    members=subprocess.check_output([str(zig),'ar','t',str(dest)],text=True).splitlines()
    if sorted(members)!=sorted(p.name for p in objects):raise ValueError('Archive mismatch')
    (out/'manifest.json').write_text(json.dumps(dict(sha=info['sha'],units=len(addresses),objects=len(members))))
    print(len(addresses),'units',len(members),'objects',dest.stat().st_size,'bytes',flush=True)

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('exe')
    cli.add_argument('profile')
    cli.add_argument('output')
    cli.add_argument('--clang',help='Use standalone Clang instead of Zig cc')
    args=cli.parse_args()
    build(args.exe,args.profile,args.output,args.clang)
