"""Discover direct edges within one executable PE section. Only stage sampled local code."""
import argparse, hashlib, json, random, struct, re
from collections import Counter
from pathlib import Path
import pefile
from iced_x86 import Code
from blocks import compile_body, Unsupported, HEADER

CODES={v:k for k,v in vars(Code).items() if isinstance(v,int)}

def check_tag(name):
    if not re.fullmatch('[a-zA-Z0-9_-]+',name):
        raise ValueError('Invalid local profile name')
    return Path('.local')/name

def scan(path,tag,prior=None,limit=128,steps=96):
    if prior==tag or steps<1 or limit<1:raise ValueError('Specify a new tag and positive sample and step counts')
    directory=check_tag(tag)
    directory.mkdir(exist_ok=True,parents=True)
    pe=pefile.PE(str(path),fast_load=True)
    if pe.FILE_HEADER.Machine!=0x8664:raise ValueError('Expected PE x64')
    table=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    base=pe.OPTIONAL_HEADER.ImageBase
    image=pe.get_memory_mapped_image()
    section=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text' and s.Characteristics&0x20000000)
    start=section.VirtualAddress
    end=start+min(section.Misc_VirtualSize,section.SizeOfRawData)
    text=image[start:end]
    sha=hashlib.sha256(image).hexdigest()
    old=set()
    if prior:
        profile=json.loads((check_tag(prior)/'profile.json').read_text())
        if profile['sha']!=sha:raise ValueError('Image changed, new baseline required')
        old=set(profile['accepted'])
    ep=pe.OPTIONAL_HEADER.AddressOfEntryPoint
    sec=pe.get_section_by_rva(ep)
    boot=sec.Name.rstrip(b'\0').decode('ascii','replace') if sec else 'none'
    pe.parse_data_directories(directories=[1])
    iat={i.address:(dll.dll.decode(errors="replace"),i.name.decode(errors="replace") if i.name else "#"+str(i.ordinal))
         for dll in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[]) for i in dll.imports}
    from iced_x86 import Decoder
    def attempt(rva):
        trace={}
        try:
            body=compile_body(text,'block'+str(rva),base+start,entry=base+rva,max_steps=steps,trace=trace)
            if 'goto leave;' not in body:return None,trace,'no return'
            return body,trace,'closed'
        except Unsupported as exc:
            last=CODES[trace[next(reversed(trace))]] if trace else 'invalid entry'
            if trace and str(exc) in ('indirect call','indirect jump'):
                pc=next(reversed(trace))
                ins=Decoder(64,image[pc-base:pc-base+15],ip=pc).decode()
                if ins.is_ip_rel_memory_operand and ins.ip_rel_memory_address in iat:
                    return None,trace,'IAT '+'!'.join(iat[ins.ip_rel_memory_address])
            return None,trace,str(exc) or last
    entry_status=attempt(ep)[2] if start<=ep<end else 'outside .text'
    print(path.name,'entry section',boot,entry_status,flush=True)
    accepted=set()
    linked=set()
    failed=Counter()
    sample={}
    rng=random.Random(741)
    count=eligible=0
    for a,b,_ in struct.iter_unpack('<III',pe.get_data(table.VirtualAddress,table.Size)):
        if not (0<b-a<=512 and start<=a<b<=end):continue
        count+=1
        body,trace,reason=attempt(a)
        if body is None:
            failed[reason]+=1
            continue
        accepted.add(a)
        if any(not base+a<=pc<base+b for pc in trace):linked.add(a)
        if a in old:continue

        if not prior and a not in linked:continue
        eligible+=1
        if len(sample)<limit:sample[a]=body
        else:
            k=rng.randrange(eligible)
            if k<limit:
                del sample[list(sample)[k]]
                sample[a]=body
    print(tag,'roots',count,'closed',len(accepted),'multi-range',len(linked),
          'delta',len(accepted-old),'lost',len(old-accepted),'sample',len(sample),flush=True)
    print(failed.most_common(12),flush=True)
    (directory/'profile.json').write_text(json.dumps(dict(sha=sha,base=base,accepted=sorted(accepted),
         linked=sorted(linked),failed=failed,rootCount=count,entrySection=boot,entryStatus=entry_status)))
    if old-accepted:raise AssertionError('Previously accepted roots lost')
    if not sample:return
    (directory/'image.bin').write_bytes(image)
    (directory/'regions.txt').write_text(json.dumps(dict.fromkeys(sample,'')))
    with (directory/'blocks.c').open('w') as f:
        f.write(HEADER.replace('static U read_le','static __attribute__((always_inline)) U read_le'))
        f.writelines(sample.values())

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('exe',type=Path)
    cli.add_argument('tag')
    cli.add_argument('--prior')
    cli.add_argument('--sample',type=int,default=128)
    cli.add_argument('--steps',type=int,default=96)
    args=cli.parse_args()
    scan(args.exe,args.tag,args.prior,args.sample,args.steps)
