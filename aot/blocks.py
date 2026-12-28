"""Static block compiler. No instruction stream or decoder is shipped on iOS."""
from pathlib import Path
from iced_x86 import (Decoder, Register as R, RegisterExt as RE, Mnemonic as M,
                      OpKind as K, MemorySizeExt, EncodingKind)
from lift import require, Unsupported, reg, address, OPS, IMM

HEADER = Path(__file__).with_name('guest.h').read_text()
IMPORTS = {
    'kernel32.dll': ('GetLastError','SetLastError'),
    'vcruntime140.dll': ('memcpy','memmove','memcmp','memset'),
    'api-ms-win-crt-string-l1-1-0.dll': ('strlen',),
}
COND = {M.JE:'z', M.JNE:'!z', M.JB:'c', M.JAE:'!c', M.JBE:'c||z',
        M.JA:'!c&&!z', M.JL:'s!=o', M.JGE:'s==o', M.JG:'!z&&s==o',
        M.JLE:'z||s!=o', M.JS:'s', M.JNS:'!s', M.JO:'o', M.JNO:'!o'}
VECTOR = {}
for op,names in [('+','ADDPS PADDD'),('-','SUBPS PSUBD'),('*','MULPS PMULLD'),
                 ('^','XORPS PXOR'),('&','ANDPS PAND'),('|','ORPS POR')]:
    for name in names.split():
        for prefix in ('','V'):
            VECTOR[getattr(M,prefix+name)] = (op, name in ('ADDPS','SUBPS','MULPS'))

VMOVE = {getattr(M,prefix+n):n in ('MOVAPS','MOVAPD','MOVDQA')
         for prefix in ('','V') for n in ('MOVAPS','MOVAPD','MOVDQA','MOVUPS','MOVUPD','MOVDQU')}

def move_vector(i):
    require(i.encoding in (EncodingKind.LEGACY,EncodingKind.VEX) and i.op_count==2)
    store=i.op0_kind==K.MEMORY
    load=i.op1_kind==K.MEMORY
    register=i.op1_register if store else i.op0_register
    w=RE.size(register)
    require(w in (16,32))
    first=R.XMM0 if w==16 else R.YMM0
    idx=register-first
    require(0<=idx<16)
    out=[]
    if store or load:
        require(MemorySizeExt.size(i.memory_size)==w)
        out.append(f'U p={address(i)};if(!valid(g,p,{w}))return 0;')
        if VMOVE[i.mnemonic]:out.append(f'if(p%{w})return 0;')
        for h in range(w//16):
            val=f'&g->v[{idx}][{h}]'
            ptr=f'g->mem+(p-g->base)+{h*16}'
            dst,src=(ptr,val) if store else (val,ptr)
            out.append(f'__builtin_memcpy({dst},{src},16);')
    else:
        other=i.op1_register-first
        require(0<=other<16)
        for h in range(w//16):
            out.append(f'g->v[{idx}][{h}]=g->v[{other}][{h}];')
    if not store and w==16 and i.encoding==EncodingKind.VEX:
        out.append(f'g->v[{idx}][1]=(V){{0}};')
    return out

def vector(i):
    require(i.encoding in (EncodingKind.LEGACY,EncodingKind.VEX))
    vex = i.encoding==EncodingKind.VEX
    require(i.op_count==2+vex and all(i.op_kind(n)==K.REGISTER for n in range(i.op_count)))
    w=RE.size(i.op0_register)
    require(w in (16,32))
    first=R.XMM0 if w==16 else R.YMM0
    d,a,b=[i.op_register(j)-first for j in (0,int(vex),1+int(vex))]
    require(all(0<=v<16 for v in (a,b,d)))
    op,fp=VECTOR[i.mnemonic]
    cast='(F)' if fp else ''
    result=[f'g->v[{d}][{h}]=(V)({cast}g->v[{a}][{h}]{op}{cast}g->v[{b}][{h}]);'
            for h in range(w//16)]
    if vex and w==16:
        result.append(f'g->v[{d}][1]=(V){{0}};')
    return result

def scalar(i):
    m=i.mnemonic
    if m==M.NOP: return []
    if m in (M.PUSH,M.POP):
        require(i.op0_kind==K.REGISTER and RE.size(i.op0_register)==8)
        d=reg(i.op0_register)
        require(d!='r[4]')
        if m==M.PUSH:
            return ['if(!valid(g,r[4]-8,8))return 0;',f'r[4]-=8;write_le(g,r[4],{d},8);']
        return ['if(!valid(g,r[4],8))return 0;',f'{d}=read_le(g,r[4],8);r[4]+=8;']
    require(i.op_count==2)
    if i.op0_kind==K.MEMORY:
        require(m==M.MOV)
        n=MemorySizeExt.size(i.memory_size)
        require(n in (4,8))
        if i.op1_kind==K.REGISTER: src=reg(i.op1_register)
        else:
            require(i.op1_kind in IMM)
            src=f'{i.immediate(1)}ULL'
        return [f'U p={address(i)};if(!valid(g,p,{n}))return 0;',f'write_le(g,p,{src},{n});']
    require(i.op0_kind==K.REGISTER)
    d=reg(i.op0_register)
    w=RE.size(i.op0_register)
    t='W' if w==4 else 'U'
    out=[]
    if i.op1_kind==K.MEMORY:
        p=address(i)
        if m==M.LEA: src=p
        else:
            n=MemorySizeExt.size(i.memory_size)
            require(n in (1,2,4,8))
            out.append(f'if(!valid(g,{p},{n}))return 0;')
            src=f'read_le(g,{p},{n})'
    elif i.op1_kind==K.REGISTER: src=reg(i.op1_register)
    else:
        require(i.op1_kind in IMM)
        src=f'{i.immediate(1)}ULL'
    if m in (M.MOV,M.MOVZX,M.LEA):
        return out+[f'{d}=({t})({src});']
    op=OPS.get(m,{M.CMP:'-',M.TEST:'&'}.get(m))
    require(op is not None)
    shift=w*8-1
    out.extend([f'{t} a={d},b={src},v=a{op}b;',f'g->z=v==0;g->s=v>>{shift};'])
    if op=='-': out.append(f'g->c=a<b;g->o=((a^b)&(a^v))>>{shift};')
    elif op=='+': out.append(f'g->c=v<a;g->o=(~(a^b)&(a^v))>>{shift};')
    else: out.append('g->c=g->o=0;')
    if m not in (M.CMP,M.TEST): out.append(f'{d}=v;')
    return out

def compile_body(raw,name,base=0x1000,imports=None):
    """Compile a closed region. Any unrecognised reachable edge rejects the region."""
    todo=[base]
    blocks={}
    returns=set()
    used=set()
    while todo:
        pc=todo.pop()
        if pc in blocks: continue
        require(base<=pc<base+len(raw))
        i=Decoder(64,raw[pc-base:pc-base+15],ip=pc).decode()
        require(not i.is_invalid and not i.has_lock_prefix and not i.has_segment_prefix)
        nxt=i.next_ip
        require(used.isdisjoint(range(pc,nxt)))
        used.update(range(pc,nxt))
        m=i.mnemonic
        lines=[]
        if m==M.RET:
            require(i.len==1)
            lines=['goto leave;']
        elif m==M.CALL and i.is_ip_rel_memory_operand:
            dll,fn=(imports or {}).get(i.ip_rel_memory_address,('',''))
            require(fn in IMPORTS.get(dll.lower(),()))
            lines=[f'if(!win_{fn}(g))return 0;']
        elif m in COND or m in (M.JMP,M.CALL):
            require(i.op0_kind==K.NEAR_BRANCH64)
            target=i.near_branch_target
            todo.append(target)
            if m==M.CALL:
                returns.add(nxt)
                lines=['if(!valid(g,r[4]-8,8))return 0;',f'r[4]-=8;write_le(g,r[4],{nxt}ULL,8);depth++;']
            if m in COND:
                cond=''.join('g->'+ch if ch in 'zcso' else ch for ch in COND[m])
                lines.append(f'if({cond})goto L{target};')
            else: lines.append(f'goto L{target};')
        elif m in VMOVE:
            lines=move_vector(i)
        else:
            lines=vector(i) if m in VECTOR else scalar(i)
        if m not in (M.JMP,M.RET):
            todo.append(nxt)
            if m!=M.CALL or i.is_ip_rel_memory_operand: lines.append(f'goto L{nxt};')
        blocks[pc]=lines
    body=[f'__attribute__((noinline)) int {name}(Guest *g){{',
          'U *r=g->r,depth=0,ret;']
    for pc,lines in blocks.items():
        body.extend([f'L{pc}: {{if(!g->budget)return 0;g->budget--;',*lines,'}'])
    body+=['leave: if(!depth)return 1;', 'if(!valid(g,r[4],8))return 0;',
           'ret=read_le(g,r[4],8);r[4]+=8;depth--;']
    body.extend(f'if(ret=={pc}ULL)goto L{pc};' for pc in sorted(returns))
    return '\n'.join(body+['return 0;}',''])
