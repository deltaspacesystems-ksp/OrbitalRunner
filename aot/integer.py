"""Integer lowering with x86 subregister semantics and explicit flag widths."""
from iced_x86 import Mnemonic as M, OpKind as K, Register as R, RegisterExt as RE, MemorySizeExt, RflagsBits
from lift import require, OPS, IMM, address

TYPES={1:'B',2:'unsigned short',4:'W',8:'U'}
UNARY={M.INC,M.DEC,M.NEG,M.NOT}
IMMEDIATES=IMM+(K.IMMEDIATE8,K.IMMEDIATE16,K.IMMEDIATE8TO16)
def operand(r):
    require(RE.is_gpr(r))
    w=RE.size(r)
    pos=8 if R.AH<=r<=R.BH else 0
    dst=f'r[{RE.full_register(r)-R.RAX}]'
    read=f'(({TYPES[w]})({dst}>>{pos}))'
    def put(v):
        if w>=4:return f'{dst}=({TYPES[w]})({v});'
        mask=((1<<(8*w))-1)<<pos
        return f'{dst}=({dst}&~{mask}ULL)|((U)({TYPES[w]})({v})<<{pos});'
    return w,read,put

def load(out,p,w):
    require(w in TYPES)
    out.append(f'const B *src=readable(g,{p},{w});if(!src)return 0;U loaded=0;__builtin_memcpy(&loaded,src,{w});')
    return 'loaded'

def conditions(table,prefix):
    return {getattr(M,prefix+k[1:]):v for k,m in vars(M).items() if k.startswith('J') and m in table
            for v in [table[m]] if hasattr(M,prefix+k[1:])}

def flag_expr(condition):
    return ''.join('g->'+ch if ch in 'zcso' else ch for ch in condition)

def multiply(i):
    """Signed two/three-operand IMUL and full-width RDX:RAX products."""
    out=[]
    pos=0 if i.op_count==1 else 1
    if i.op_kind(pos)==K.MEMORY:
        width=MemorySizeExt.size(i.memory_size)
        src=load(out,address(i),width)
    else:
        width,src,_=operand(i.op_register(pos))
    require(width in (4,8))
    t=TYPES[width]
    bits=8*width
    if pos==0:
        lhs='r[0]'
    else:
        w,lhs,put=operand(i.op0_register)
        require(w==width and i.mnemonic==M.IMUL)
        if i.op_count==3:lhs=f'{i.immediate(2)}ULL'
    out.append(f'{t} a=({t})({lhs}),b=({t})({src});')
    if i.mnemonic==M.IMUL:
        signed='int' if width==4 else 'long long'
        out.extend([f'__int128 p=(__int128)({signed})a*({signed})b;',
                    f'g->c=g->o=p!=(__int128)({signed})p;'])
    else:
        out.extend(['unsigned __int128 p=(unsigned __int128)a*b;',
                    f'g->c=g->o=(p>>{bits})!=0;'])
    if pos==0:
        out.append(f'r[0]=({t})p;r[2]=({t})((unsigned __int128)p>>{bits});')
    else:out.append(put('p'))
    return out

LOCKED={M.XADD,M.INC,M.DEC,M.CMPXCHG,M.ADD,M.SUB,M.AND,M.OR,M.XOR}
def atomic_memory(i):
    require(i.op0_kind==K.MEMORY)
    m=i.mnemonic
    w=MemorySizeExt.size(i.memory_size)
    require(w in TYPES)
    t=TYPES[w]
    shift=8*w-1
    out=[f'U p={address(i)};B *ptr=writable(g,p,{w});',
         f'if(!ptr||p%{w}||(U)ptr%{w})return 0;{t} *slot=({t}*)ptr;']
    if m in (M.INC,M.DEC):src='1'
    elif i.op1_kind==K.REGISTER:
        width,src,put=operand(i.op1_register)
        require(w==width)
    else:
        require(i.op1_kind in IMMEDIATES and m not in (M.CMPXCHG,M.XADD))
        src=f'{i.immediate(1)}ULL'
    if m==M.CMPXCHG:
        _,acc,write=operand({1:R.AL,2:R.AX,4:R.EAX,8:R.RAX}[w])
        out.extend([f'{t} a={acc},b=a,desired={src};',
                    'if(!__atomic_compare_exchange_n(slot,&b,desired,0,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST)){'+write('b')+'}',
                    f'{t} v=({t})(a-b);'])
        op='-'
    else:
        op=OPS.get(m,{M.XADD:'+',M.INC:'+',M.DEC:'-'}.get(m))
        fn={'+':'add','-':'sub','|':'or','&':'and','^':'xor'}[op]
        out.append(f'{t} b=({t})({src}),a=__atomic_fetch_{fn}(slot,b,__ATOMIC_SEQ_CST),v=({t})(a{op}b);')
        if m==M.XADD:out.append(put('a'))
    out.append(f'g->z=v==0;g->s=v>>{shift};')
    if op in ('+','-'):
        if m not in (M.INC,M.DEC):out.append('g->c=v<a;' if op=='+' else 'g->c=a<b;')
        mask='(~(a^b))' if op=='+' else '(a^b)'
        out.append(f'g->o=({mask}&(a^v))>>{shift};')
    else:out.append('g->c=g->o=0;')
    return out

def integer(i,cmov,setcc):
    m=i.mnemonic
    if m in (M.BSR,M.BSF):
        w,_,put=operand(i.op0_register)
        require(w in (2,4,8))
        out=[]
        if i.op1_kind==K.MEMORY:
            src=load(out,address(i),w)
        else:
            _,src,_=operand(i.op1_register)
        # Zero leaves the destination architecturally undefined. Decline this
        # path before calling clz/ctz, which also require nonzero inputs.
        index='63u-__builtin_clzll(a)' if m==M.BSR else '__builtin_ctzll(a)'
        return out+[f'U a={src};if(!a)return 0;g->z=0;',put(index)]
    if m in (M.BT,M.BTS,M.BTR,M.BTC):
        require(i.op0_kind==K.REGISTER)
        w,read,put=operand(i.op0_register)
        idx=operand(i.op1_register)[1] if i.op1_kind==K.REGISTER else str(i.immediate8)
        mask={M.BTS:'a|bit',M.BTR:'a&~bit',M.BTC:'a^bit'}
        out=[f'U a={read},bit=1ULL<<(({idx})&{w*8-1});g->c=(a&bit)!=0;']
        if m!=M.BT:out.append(put(mask[m]))
        return out
    if i.has_lock_prefix and m in LOCKED:return atomic_memory(i)
    if m==M.XCHG:
        if i.op0_kind==K.MEMORY:
            w,src,put=operand(i.op1_register)
            require(w==MemorySizeExt.size(i.memory_size) and w in (1,2,4,8))
            t=TYPES[w]
            return [f'U p={address(i)};B *ptr=writable(g,p,{w});',
                    f'if(!ptr||p%{w}||(U)ptr%{w})return 0;',
                    f'{t} old=__atomic_exchange_n(({t}*)ptr,{src},__ATOMIC_SEQ_CST);',put('old')]
        require(i.op0_kind==i.op1_kind==K.REGISTER)
        w,a,put_a=operand(i.op0_register)
        other,b,put_b=operand(i.op1_register)
        require(w==other)
        return [f'U x={a},y={b};',put_a('y'),put_b('x')]
    if m in (M.DIV,M.IDIV):
        out=[]
        if i.op0_kind==K.MEMORY:
            require(MemorySizeExt.size(i.memory_size)==4)
            src=load(out,address(i),4)
        else:
            width,src,_=operand(i.op0_register)
            require(width==4)
        out.append(f'U num=(r[2]<<32)|(W)r[0];W den={src};if(!den)return 0;')
        if m==M.IDIV:
            # Check INT64_MIN / -1 before division to avoid C signed overflow.
            out.extend(['if(num==(1ULL<<63)&&den==~0u)return 0;',
                        'long long x=(long long)num,y=(int)den,q=x/y;',
                        'if(q>2147483647LL||q< -2147483648LL)return 0;',
                        'r[0]=(W)q;r[2]=(W)(x%y);'])
        else:
            out.append('U q=num/den;if(q>0xffffffffULL)return 0;r[0]=q;r[2]=num%den;')
        return out
    if m in (M.IMUL,M.MUL):return multiply(i)
    if m in (M.ADC,M.SBB):
        require(i.op0_kind==K.REGISTER)
        w,old,put=operand(i.op0_register)
        out=[]
        if i.op1_kind==K.REGISTER:_,src,_=operand(i.op1_register)
        elif i.op1_kind==K.MEMORY:src=load(out,address(i),w)
        else:
            require(i.op1_kind in IMMEDIATES)
            src=f'{i.immediate(1)}ULL'
        t=TYPES[w]
        op='-' if m==M.SBB else '+'
        carry='a<b||(a==b&&cin)' if m==M.SBB else 'v<a||(v==a&&cin)'
        mask='(a^b)' if m==M.SBB else '(~(a^b))'
        n=w*8-1
        return out+[f'{t} a=({t})({old}),b=({t})({src}),cin=g->c,v=({t})(a{op}b{op}cin);',
                    f'g->c={carry};g->o=({mask}&(a^v))>>{n};g->z=!v;g->s=v>>{n};',put('v')]
    require(m in OPS or m in (M.MOV,M.LEA,M.MOVSX,M.MOVSXD,M.MOVZX,M.CMP,M.TEST) or
            m in UNARY or m in setcc or m in cmov)
    out=[]
    if i.op0_kind==K.MEMORY:
        w=MemorySizeExt.size(i.memory_size)
        require(w in TYPES)
        out.append(f'U p={address(i)};')
        if m not in (M.CMP,M.TEST):out.append(f'if(!writable(g,p,{w}))return 0;')
        old=load(out,'p',w) if m!=M.MOV and m not in setcc else None
        def put(v):return f'if(!store_guest(g,p,{v},{w}))return 0;'
    else:
        require(i.op0_kind==K.REGISTER)
        w,old,put=operand(i.op0_register)
    if m in setcc:return out+[put('('+flag_expr(setcc[m])+')')]
    t=TYPES[w]
    if m==M.NOT:return out+[put(f'~({old})')]
    if m in UNARY:src='1'
    elif i.op1_kind==K.MEMORY:
        size=MemorySizeExt.size(i.memory_size)
        src=address(i) if m==M.LEA else load(out,address(i),size)
    elif i.op1_kind==K.REGISTER:size,src,_=operand(i.op1_register)
    else:
        require(i.op1_kind in IMMEDIATES)
        src=f'{i.immediate(1)}ULL'
    if m in (M.MOVSX,M.MOVSXD):
        require(size in (1,2,4))
        sign=1<<(size*8-1)
        return out+[put(f'(((U)({src})&{2*sign-1}ULL)^{sign}ULL)-{sign}ULL')]
    if m in (M.MOV,M.MOVZX,M.LEA):return out+[put(src)]
    if m in cmov:return out+[put(f'({flag_expr(cmov[m])})?({src}):({old})')]
    op=OPS.get(m,{M.CMP:'-',M.TEST:'&',M.INC:'+',M.DEC:'-',M.NEG:'-'}.get(m))
    if m==M.NEG:src,old=old,'0'
    shift=w*8-1
    out.extend([f'{t} a=({t})({old}),b=({t})({src}),v=({t})(a{op}b);',
                f'g->z=v==0;g->s=v>>{shift};'])
    if op in ('-','+'):
        if m not in (M.INC,M.DEC):out.append('g->c=a<b;' if op=='-' else 'g->c=v<a;')
        mask='(a^b)' if op=='-' else '(~(a^b))'
        out.append(f'g->o=({mask}&(a^v))>>{shift};')
    else:out.append('g->c=g->o=0;')
    if m not in (M.CMP,M.TEST):out.append(put('v'))
    return out

SHIFT={M.SHL,M.SAL,M.SHR,M.SAR,M.ROL,M.ROR}
def shift(i):
    """32/64-bit register forms using only unsigned C shifts."""
    require(i.op0_kind==K.REGISTER)
    width,read,put=operand(i.op0_register)
    require(width in (4,8))
    bits=8*width
    if i.op1_kind==K.REGISTER:
        require(i.op1_register==R.CL)
        head=f'W n=r[1]&{bits-1};{TYPES[width]} a={read},v=a;'
        if i.mnemonic not in (M.ROL,M.ROR):
            if i.mnemonic in (M.SHL,M.SAL):
                expr='a<<n'
                carry=f'(a>>({bits}-n))&1'
                overflow=f'(v>>{bits-1})^g->c'
            else:
                expr='a>>n'
                carry='(a>>(n-1))&1'
                overflow=f'a>>{bits-1}'
                if i.mnemonic==M.SAR:
                    expr+=f'|((({TYPES[width]})0-(a>>{bits-1}))<<({bits}-n))'
                    overflow='0'
            return [head,f'if(n){{v={expr};g->c={carry};g->z=!v;g->s=v>>{bits-1};',
                    f'no_zs=0;no_of=n!=1;if(n==1)g->o={overflow};}}',put('v')]
        left=i.mnemonic==M.ROL
        expr=f'(a<<n)|(a>>({bits}-n))' if left else f'(a>>n)|(a<<({bits}-n))'
        carry='v&1' if left else f'v>>{bits-1}'
        overflow=f'(v>>{bits-1})^g->c' if left else f'((v>>{bits-1})^(v>>{bits-2}))&1'
        return [head,
                f'if(n){{v={expr};g->c={carry};no_zs&=~{RflagsBits.CF}u;no_of=n!=1;if(n==1)g->o={overflow};}}',
                put('v')]
    require(i.op1_kind==K.IMMEDIATE8)
    n=i.immediate(1)&(bits-1)
    if n==0:return [put(read)]
    t=TYPES[width]
    m=i.mnemonic
    if m in (M.SHL,M.SAL):
        expr=f'a<<{n}'
        carry=f'(a>>{bits-n})&1'
    elif m in (M.SHR,M.SAR):
        expr=f'a>>{n}'
        if m==M.SAR:expr+=f'|((({t})0-(a>>{bits-1}))<<{bits-n})'
        carry=f'(a>>{n-1})&1'
    elif m==M.ROL:
        expr=f'(a<<{n})|(a>>{bits-n})'
        carry='v&1'
    else:
        expr=f'(a>>{n})|(a<<{bits-n})'
        carry=f'v>>{bits-1}'
    lines=[f'{t} a={read},v={expr};g->c={carry};']
    if m not in (M.ROL,M.ROR):lines.append(f'g->z=v==0;g->s=v>>{bits-1};')
    if n==1:
        if m==M.SAR:of='0'
        elif m==M.SHR:of=f'a>>{bits-1}'
        elif m==M.ROR:of=f'((v>>{bits-1})^(v>>{bits-2}))&1'
        else:of=f'(v>>{bits-1})^g->c'
        lines.append('g->o='+of+';')
    return lines+[put('v')]
