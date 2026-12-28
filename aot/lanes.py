"""Legacy SSE data movement and finite binary32 arithmetic. Upper YMM lanes survive."""
from iced_x86 import Code, Register as R, OpKind as K
from lift import address,require
FLOAT_OP={Code.MULSS_XMM_XMMM32:'*',Code.ADDSS_XMM_XMMM32:'+',Code.SUBSS_XMM_XMMM32:'-'}
PERMUTE={
    Code.UNPCKLPS_XMM_XMMM128:(0,4,1,5),Code.UNPCKHPS_XMM_XMMM128:(2,6,3,7),
    Code.UNPCKLPD_XMM_XMMM128:(0,1,4,5),Code.UNPCKHPD_XMM_XMMM128:(2,3,6,7)
}
SHUF=Code.SHUFPS_XMM_XMMM128_IMM8
PSHUF=Code.PSHUFD_XMM_XMMM128_IMM8
LANES=set(FLOAT_OP)|set(PERMUTE)|{SHUF,PSHUF}

def lanes(i):
    dst=i.op0_register-R.XMM0
    require(0<=dst<16)
    fp=i.code in FLOAT_OP
    lines=[f'V a=g->v[{dst}][0],b={{0}};']
    if i.op1_kind==K.MEMORY:
        n=4 if fp else 16
        lines.append(f'U p={address(i)};const B *src=readable(g,p,{n});if(!src)return 0;')
        if not fp:lines.append('if(p&15)return 0;')
        lines.append(f'__builtin_memcpy(&b,src,{n});')
    else:
        src=i.op1_register-R.XMM0
        require(0<=src<16)
        lines.append(f'b=g->v[{src}][0];')
    if fp:
        # MXCSR traps, non-finite operands and NaN payload selection not modeled.
        lines.append('if((a[0]&0x7f800000u)==0x7f800000u||(b[0]&0x7f800000u)==0x7f800000u)return 0;')
        lines.append(f'float v=((F)a)[0]{FLOAT_OP[i.code]}((F)b)[0];')
        lines.append(f'__builtin_memcpy(&g->v[{dst}][0],&v,4);')
        return lines
    if i.code in (SHUF,PSHUF):
        indices=[((i.immediate8>>(2*k))&3)+(4 if k>=2 or i.code==PSHUF else 0) for k in range(4)]
    else:indices=PERMUTE[i.code]
    expr=','.join(f'{"ab"[k//4]}[{k%4}]' for k in indices)
    return lines+[f'g->v[{dst}][0]=(V){{{expr}}};']
