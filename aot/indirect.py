"""Exercise isolated indirect instructions from the local PE against a known callee."""
import json,sys,struct
from collections import Counter
from pathlib import Path
import pefile
from iced_x86 import Decoder, Mnemonic as M, OpKind as K, Register as R
from blocks import HEADER,compile_body,Unsupported
from module_aot import Unit,link

pe=pefile.PE(sys.argv[1],fast_load=True)
d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
image=pe.get_memory_mapped_image()
stats=Counter()
seen=set()
cases={}
out=Path('.local')
out.mkdir(exist_ok=True)
target=0x147f00000
callee=bytes.fromhex('b82a000000c3')
module='--module' in sys.argv
units={target:compile_body(callee,'unit'+str(target),target,module=Unit(()))}
with (out/'indirect.c').open('w') as f:
    f.write(HEADER.replace('static U read_le','static __attribute__((always_inline)) U read_le'))
    for a,b,_ in struct.iter_unpack('<III',pe.get_data(d.VirtualAddress,d.Size)):
        if len(cases)>=256:break
        for i in Decoder(64,image[a:b],ip=a):
            if i.mnemonic not in (M.CALL,M.JMP) or i.is_ip_rel_memory_operand:continue
            mem=i.op0_kind==K.MEMORY
            if mem:
                if i.memory_index!=R.NONE or i.memory_displacement>2048:continue
                idx=i.memory_base-R.RAX
            elif i.op0_kind==K.REGISTER:idx=i.op0_register-R.RAX
            else:continue
            if idx not in range(16) or idx==4:continue
            raw=image[i.ip:i.next_ip]
            if raw in seen:continue
            call=i.mnemonic==M.CALL
            entry=0x140000000+len(cases)*32
            code=raw+b'\xc3'
            try:
                if module:
                    units[entry]=compile_body(code,'unit'+str(entry),entry,module=Unit(()))
                else:
                    body=compile_body(code,'link'+str(entry),entry,regions={target:callee},targets={entry:[target]})
            except Unsupported:continue
            if not module:f.write(body)
            seen.add(raw)
            cases[entry]=[idx,mem,i.memory_displacement,call,{entry:code.hex(),target:callee.hex()}]
            stats[('call' if call else 'jmp')+('_mem' if mem else '_reg')]+=1
            if len(cases)>=256:break
    if module:
        for part in link(units):print(part,file=f)
        for entry in cases:print(f'int link{entry}(Guest *g){{return run_module(g,{entry}ULL);}}',file=f)
print(stats)
(out/'indirect.json').write_text(json.dumps(cases))
