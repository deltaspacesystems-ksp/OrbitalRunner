"""Run one private Windows AOT cycle. Never sends the PE or derived data to CI."""
import argparse, hashlib, json, os, subprocess, sys
from pathlib import Path
import pefile
from graph import scan, check_tag, compile_body, HEADER

def replay(exe, tags, folder, steps):
    """Regenerate old samples with the current translator, checking image identity."""
    pe=pefile.PE(str(exe), fast_load=True)
    image=pe.get_memory_mapped_image()
    section=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text' and s.Characteristics&0x20000000)
    start=section.VirtualAddress
    text=image[start:start+min(section.Misc_VirtualSize,section.SizeOfRawData)]
    base=pe.OPTIONAL_HEADER.ImageBase
    sha=hashlib.sha256(image).hexdigest()
    roots={}
    for tag in tags:
        old=check_tag(tag)
        if json.loads((old/'profile.json').read_text())['sha']!=sha:raise ValueError('Different PE')
        roots.update(json.loads((old/'regions.txt').read_text()))
    folder.mkdir(exist_ok=False,parents=True)
    with (folder/'blocks.c').open('w') as stream:
        stream.write(HEADER.replace('static U read_le','static __attribute__((always_inline)) U read_le'))
        for key in roots:
            entry=int(key)
            stream.write(compile_body(text,'block'+str(entry),base+start,entry=base+entry,max_steps=steps))
    (folder/'profile.json').write_text(json.dumps(dict(base=base,sha=sha,replayed=tags)))
    (folder/'regions.txt').write_text(json.dumps(roots))
    (folder/'image.bin').write_bytes(image)

def verify(tag):
    out=check_tag(tag)
    if not (out/'regions.txt').exists():
        print('No sample generated. No execution comparison made.')
        return
    zig=Path('.tools')/'ziglang'/('zig.exe' if os.name=='nt' else 'zig')
    subprocess.run([str(zig),'cc','-target','aarch64-ios','-O1','-g0','-ffp-contract=off',
        '-ffreestanding','-fno-stack-protector','-fno-vectorize','-fno-slp-vectorize','-fno-jump-tables',
        '-c',str(out/'blocks.c'),'-o',str(out/'blocks.o')],check=True)
    passed=set()
    uncertain=set()
    counts={}
    entries=set(json.loads((out/'regions.txt').read_text()))
    linker=['--linker',os.environ['AOT_LD64']] if 'AOT_LD64' in os.environ else []
    for pattern in ('random','pointers','aligned','zero'):
        subprocess.run([sys.executable,'aot/compare_regions.py','--profile',tag,'--pattern',pattern,*linker],check=True)
        results=set(json.loads((out/('passed-'+pattern+'.json')).read_text()))
        if not results<=entries:raise ValueError('Unexpected comparison output')
        counts[pattern]=len(results)
        passed.update(results)
        uncertain.update(json.loads((out/('uncertain-'+pattern+'.json')).read_text()))
    summary=dict(sample=len(entries),compared=len(passed),notCompared=len(entries-passed),
                 inconclusiveSSE=len(uncertain),onlyInconclusive=len(uncertain-passed),
                 clean=len(passed-uncertain),notReached=len(entries-(passed|uncertain)),matches=counts)
    print(tag,summary)
    (out/'results.json').write_text(json.dumps(summary,indent=2))
    if not passed:raise RuntimeError('No completed comparisons')

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('exe',type=Path)
    cli.add_argument('tag')
    modes=cli.add_mutually_exclusive_group()
    modes.add_argument('--prior')
    modes.add_argument('--replay',nargs='+')
    cli.add_argument('--sample',type=int,default=128)
    cli.add_argument('--steps',type=int,default=256)
    args=cli.parse_args()
    out=check_tag(args.tag)
    if out.exists():cli.error('Use a new local profile name to keep previous results intact')
    if args.replay:replay(args.exe,args.replay,out,args.steps)
    else:scan(args.exe,args.tag,args.prior,args.sample,args.steps)
    verify(args.tag)
