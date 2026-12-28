"""Find constant Win64 CRT callback ranges passed by a pair of RIP-relative LEAs."""
import re,struct
from iced_x86 import Decoder,Mnemonic as M,Register as R,OpKind as K

def constructors(text,start,image,base,iat,ranges=None):
    slots={s:name for s,name in iat.items()
           if name.split('!')[0] in ('ucrtbase.dll','api-ms-win-crt-runtime-l1-1-0.dll')
           and name.endswith(('!_initterm','!_initterm_e'))}
    if not slots:return {}
    found={}
    for m in re.finditer(rb'(?=\x48[\x8d][\x0d\x15]....\x48\x8d[\x0d\x15]....[\xe8\xff])',text,re.S):
        off=m.start()
        dec=Decoder(64,text[off:off+20],ip=start+off)
        a,b,call=dec.decode(),dec.decode(),dec.decode()
        if call.mnemonic!=M.CALL:continue
        if call.op0_kind==K.NEAR_BRANCH64:
            pc=call.near_branch_target
            if not start<=pc<=start+len(text)-6:continue
            thunk=Decoder(64,text[pc-start:pc-start+6],ip=pc).decode()
            if thunk.mnemonic!=M.JMP:continue
        else:thunk=call
        if not thunk.is_ip_rel_memory_operand or thunk.ip_rel_memory_address not in slots:continue
        pair={i.op0_register:i.ip_rel_memory_address-base for i in (a,b)
              if i.mnemonic==M.LEA and i.is_ip_rel_memory_operand}
        if set(pair)!={R.RCX,R.RDX}:continue
        lo,hi=pair[R.RCX],pair[R.RDX]
        if (lo|hi)&7 or not 0<=lo<=hi<=len(image) or hi-lo>8*65536:continue
        pointers={p for p, in struct.iter_unpack('<Q',image[lo:hi]) if p}
        found[call.ip]=(slots[thunk.ip_rel_memory_address],pointers)
        if ranges is not None:ranges[call.ip]=(lo,hi)
    return found
