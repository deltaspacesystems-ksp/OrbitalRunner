"""Profile failed translations by instruction form, and stage just the delta for comparison."""
import argparse, hashlib, json, struct
from collections import Counter
from pathlib import Path
import pefile
from iced_x86 import Code
from blocks import compile_body, Unsupported, HEADER

def scan(path, tag, prior=None):
    pe=pefile.PE(str(path),fast_load=True)
    table=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    base=pe.OPTIONAL_HEADER.ImageBase
    assert pe.FILE_HEADER.Machine==0x8664
    image=pe.get_memory_mapped_image()
    section=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
    fingerprint=hashlib.sha256(image).hexdigest()
    directory=Path('.local')/tag
    directory.mkdir(exist_ok=True,parents=True)
    previous=set()
    if prior:
        (directory/'image.bin').write_bytes(image)
        old=json.loads((Path('.local')/prior/'profile.json').read_text())
        assert old['sha']==fingerprint
        previous=set(old['accepted'])
    codes={v:k for k,v in vars(Code).items() if isinstance(v,int)}
    mistakes=Counter()
    accepted=set()
    changed={}
    tested=0
    with (directory/'blocks.c').open('w') as c:
        c.write(HEADER.replace('static U read_le','static __attribute__((always_inline)) U read_le'))
        for a,b,_ in struct.iter_unpack('<III',pe.get_data(table.VirtualAddress,table.Size)):
            if not (0<b-a<=512 and section.contains_rva(a) and section.contains_rva(b-1)):continue
            tested+=1
            raw=image[a:b]
            try:
                code=compile_body(raw,'block'+str(a),base+a)
            except Unsupported as exc:
                tb=exc.__traceback__
                while tb and tb.tb_frame.f_code.co_name!='compile_body':tb=tb.tb_next
                state=tb.tb_frame.f_locals if tb else {}
                i=state.get('i')
                reason='outside' if not base+a<=state.get('pc',0)<base+b else codes[i.code] if i else 'unknown'
                mistakes[reason]+=1
                continue
            if 'goto leave;' not in code:
                mistakes['no exit']+=1
                continue
            accepted.add(a)
            if prior and a not in previous:
                c.write(code)
                changed[a]=raw.hex()
    print(tag,tested,'accepted',len(accepted),'delta',len(changed),'lost',len(previous-accepted),flush=True)
    print(mistakes.most_common(18),flush=True)
    (directory/'profile.json').write_text(json.dumps(dict(sha=fingerprint,base=base,accepted=sorted(accepted),failed=mistakes)))
    (directory/'regions.txt').write_text(json.dumps(changed))
    if previous-accepted:raise AssertionError('lost previously supported regions')

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('exe',type=Path)
    cli.add_argument('tag')
    cli.add_argument('--prior')
    arg=cli.parse_args()
    scan(arg.exe,arg.tag,arg.prior)
