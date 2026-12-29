"""Integer SSE lane operations. No host alignment or effective-type assumptions."""
from iced_x86 import Code,OpKind as K,Register as R
from integer import TYPES,operand,load
from lift import address,require

SIGNED={1:'signed char',2:'short',4:'int',8:'long long'}
SIZE={'B':1,'W':2,'D':4,'Q':8}
BINARY={}
SHIFT={}
UNPACK={}
WIDEN={}
PACK={}
EXTRACT={}
INSERT={}
SHUFFLE={Code.PSHUFLW_XMM_XMMM128_IMM8,Code.PSHUFHW_XMM_XMMM128_IMM8,
         Code.PSHUFB_XMM_XMMM128,Code.SHUFPD_XMM_XMMM128_IMM8}
for suffix,n in SIZE.items():
    for op,expr in (('PADD','x+y'),('PSUB','x-y'),('PCMPEQ','0ULL-(x==y)'),('PCMPGT','0ULL-(sx>sy)'),
                    ('PMINS','sx<sy?x:y'),('PMAXS','sx>sy?x:y'),('PMINU','x<y?x:y'),('PMAXU','x>y?x:y'),
                    ('PADDUS','x+y>limit?limit:x+y'),('PSUBUS','x<y?0:x-y'),
                    ('PMULL','x*y'),('PMULH','(sx*sy)>>16'),('PMULHU','(x*y)>>16')):
        code=getattr(Code,f'{op}{suffix}_XMM_XMMM128',None)
        if code is not None:BINARY[code]=(n,expr)
    for op in ('PSLL','PSRL','PSRA'):
        for rhs in ('IMM8','XMMM128'):
            code=getattr(Code,f'{op}{suffix}_XMM_{rhs}',None)
            if code is not None:SHIFT[code]=(n,op)
    for upper in ('L','H'):
        other={1:'W',2:'D',8:'DQ'}.get(n)
        if other:UNPACK[getattr(Code,f'PUNPCK{upper}{suffix}{other}_XMM_XMMM128')]=(n,upper=='H')
    for target,m in SIZE.items():
        if m<=n:continue
        for sign in ('S','Z'):
            code=getattr(Code,f'PMOV{sign}X{suffix}{target}_XMM_XMMM{128*n//m}')
            WIDEN[code]=(n,m,sign=='S')
    for form in ('R32','R64','R32M8','R64M8','R32M16','R64M16','RM32','RM64'):
        for op,table in ((f'PEXTR{suffix}_{form}_XMM_IMM8',EXTRACT),(f'PINSR{suffix}_XMM_{form}_IMM8',INSERT)):
            code=getattr(Code,op,None)
            if code is not None:table[code]=n
for name in ('PACKSSWB','PACKUSWB','PACKSSDW','PACKUSDW'):
    PACK[getattr(Code,name+'_XMM_XMMM128')]=(SIZE[name[-1]],name.startswith('PACKSS'))
OPS=set().union(BINARY,SHIFT,UNPACK,WIDEN,PACK,SHUFFLE,{Code.PMULUDQ_XMM_XMMM128,Code.PMULDQ_XMM_XMMM128})

def lane_transfer(i):
    extract=i.code in EXTRACT
    n=(EXTRACT if extract else INSERT)[i.code]
    k=(i.immediate8&(16//n-1))*n
    reg=(i.op1_register if extract else i.op0_register)-R.XMM0
    require(0<=reg<16)
    ptr=f'(B*)&g->v[{reg}][0]+{k}'
    if extract:
        out=[f'U value=0;__builtin_memcpy(&value,{ptr},{n});']
        if i.op0_kind==K.MEMORY:return out+[f'if(!store_guest(g,{address(i)},value,{n}))return 0;']
        return out+[operand(i.op0_register)[2]('value')]
    out=[]
    src=load(out,address(i),n) if i.op1_kind==K.MEMORY else operand(i.op1_register)[1]
    return out+[f'U value={src};__builtin_memcpy({ptr},&value,{n});']

def packed(i,dst):
    c=i.code
    if c in BINARY:
        n,expr=BINARY[c]
        t=TYPES[n]
        s=SIGNED[n]
        lines=[f'{t} lhs[{16//n}],rhs[{16//n}];__builtin_memcpy(lhs,&a,16);__builtin_memcpy(rhs,&b,16);',
               f'for(W k=0;k<{16//n};k++){{U x=lhs[k],y=rhs[k];']
        if 'sx' in expr:lines.append(f'long long sx=({s})x,sy=({s})y;')
        if 'limit' in expr:lines.append(f'U limit={(1<<(8*n))-1}ULL;')
        lines.append(f'lhs[k]=({t})({expr});}}')
        result='lhs'
    elif c in SHIFT:
        n,op=SHIFT[c]
        t=TYPES[n]
        s=SIGNED[n]
        lines=[f'{t} value[{16//n}];__builtin_memcpy(value,&a,16);',
               f'U count={i.immediate8};' if i.op1_kind==K.IMMEDIATE8 else 'U count;__builtin_memcpy(&count,&b,8);']
        expr={'PSLL':f'count>={8*n}?0:x<<count','PSRL':f'count>={8*n}?0:x>>count',
              'PSRA':f'({s})x>>(count>={8*n}?{8*n-1}:count)'}[op]
        lines.append(f'for(W k=0;k<{16//n};k++){{U x=value[k];value[k]=({t})({expr});}}')
        result='value'
    elif c in UNPACK:
        n,high=UNPACK[c]
        t=TYPES[n]
        count=8//n
        lines=[f'{t} lhs[{count}],rhs[{count}],value[{2*count}];',
               f'__builtin_memcpy(lhs,(B*)&a+{8*high},8);__builtin_memcpy(rhs,(B*)&b+{8*high},8);',
               f'for(W k=0;k<{count};k++){{value[2*k]=lhs[k];value[2*k+1]=rhs[k];}}']
        result='value'
    elif c in WIDEN:
        n,m,sign=WIDEN[c]
        t=(SIGNED if sign else TYPES)[n]
        lines=[f'{t} input[{16//m}];{TYPES[m]} value[{16//m}];__builtin_memcpy(input,&b,sizeof input);',
               f'for(W k=0;k<{16//m};k++)value[k]=input[k];']
        result='value'
    elif c in PACK:
        n,sign=PACK[c]
        low,high=(-(1<<(8*n-1)),(1<<(8*n-1))-1) if sign else (0,(1<<(8*n))-1)
        lines=[f'{SIGNED[2*n]} input[{16//n}];{TYPES[n]} value[{16//n}];',
               '__builtin_memcpy(input,&a,16);__builtin_memcpy((B*)input+16,&b,16);',
               f'for(W k=0;k<{16//n};k++){{int x=input[k];value[k]=x<{low}?{low}:x>{high}?{high}:x;}}']
        result='value'
    elif c in (Code.PMULUDQ_XMM_XMMM128,Code.PMULDQ_XMM_XMMM128):
        cast='(U)' if c==Code.PMULUDQ_XMM_XMMM128 else '(long long)(int)'
        lines=[f'U value[2];for(W k=0;k<2;k++)value[k]={cast}a[2*k]*{cast}b[2*k];']
        result='value'
    elif c==Code.PSHUFB_XMM_XMMM128:
        lines=['B value[16];for(W k=0;k<16;k++){B j=((B*)&b)[k];value[k]=j&128?0:((B*)&a)[j&15];}']
        result='value'
    elif c==Code.SHUFPD_XMM_XMMM128_IMM8:
        lines=[f'U value[2];__builtin_memcpy(value,(B*)&a+{8*(i.immediate8&1)},8);',
               f'__builtin_memcpy(value+1,(B*)&b+{8*((i.immediate8>>1)&1)},8);']
        result='value'
    else:
        require(c in SHUFFLE)
        start=4 if c==Code.PSHUFHW_XMM_XMMM128_IMM8 else 0
        lines=['unsigned short value[8],input[8];__builtin_memcpy(input,&b,16);__builtin_memcpy(value,&b,16);',
               f'for(W k=0;k<4;k++)value[{start}+k]=input[{start}+(({i.immediate8}>>(2*k))&3)];']
        result='value'
    return lines+[f'__builtin_memcpy(&g->v[{dst}][0],{result},16);']
