"""Legacy SSE data movement and finite binary32 arithmetic. Upper YMM lanes survive."""
from iced_x86 import Code, Register as R, OpKind as K
from lift import address,require
FLOAT_OP={Code.MULSS_XMM_XMMM32:'*',Code.ADDSS_XMM_XMMM32:'+',Code.SUBSS_XMM_XMMM32:'-'}
FLOAT_OP.update({Code.DIVSS_XMM_XMMM32:'/',Code.SQRTSS_XMM_XMMM32:'sqrt',
                 Code.MINSS_XMM_XMMM32:'<',Code.MAXSS_XMM_XMMM32:'>'})
PERMUTE={
    Code.PUNPCKLDQ_XMM_XMMM128:(0,4,1,5),Code.PUNPCKHDQ_XMM_XMMM128:(2,6,3,7),
    Code.MOVLHPS_XMM_XMM:(0,1,4,5),Code.MOVHLPS_XMM_XMM:(6,7,2,3),
    Code.UNPCKLPS_XMM_XMMM128:(0,4,1,5),Code.UNPCKHPS_XMM_XMMM128:(2,6,3,7),
    Code.UNPCKLPD_XMM_XMMM128:(0,1,4,5),Code.UNPCKHPD_XMM_XMMM128:(2,3,6,7)
}
SHUF=Code.SHUFPS_XMM_XMMM128_IMM8
PSHUF=Code.PSHUFD_XMM_XMMM128_IMM8
COMPARE={Code.COMISS_XMM_XMMM32:4,Code.UCOMISS_XMM_XMMM32:4,
         Code.COMISD_XMM_XMMM64:8,Code.UCOMISD_XMM_XMMM64:8}
TO_XMM={Code.MOVD_XMM_RM32:4,Code.MOVQ_XMM_RM64:8,Code.MOVQ_XMM_XMMM64:8}
FROM_XMM={Code.MOVD_RM32_XMM:4,Code.MOVQ_RM64_XMM:8,Code.MOVQ_XMMM64_XMM:8}
LANES=set(FLOAT_OP)|set(PERMUTE)|{SHUF,PSHUF}|set(COMPARE)|set(TO_XMM)|set(FROM_XMM)
CONVERT={Code.CVTSI2SD_XMM_RM32:(4,'double'),Code.CVTSI2SD_XMM_RM64:(8,'double'),
         Code.CVTSI2SS_XMM_RM32:(4,'float'),Code.CVTSI2SS_XMM_RM64:(8,'float')}
DOUBLE={Code.ADDSD_XMM_XMMM64:'+',Code.SUBSD_XMM_XMMM64:'-',
        Code.MULSD_XMM_XMMM64:'*',Code.DIVSD_XMM_XMMM64:'/'}
PACKED={Code.MINPS_XMM_XMMM128:'<',Code.MAXPS_XMM_XMMM128:'>',
        Code.SQRTPS_XMM_XMMM128:'sqrt',Code.CMPPS_XMM_XMMM128_IMM8:'cmp'}
AND_NOT={Code.ANDNPS_XMM_XMMM128,Code.ANDNPD_XMM_XMMM128,Code.PANDN_XMM_XMMM128}
LANES.update(CONVERT,DOUBLE,PACKED,AND_NOT,{Code.CVTDQ2PS_XMM_XMMM128})

TRUNC={Code.CVTTSS2SI_R32_XMMM32:4,Code.CVTTSS2SI_R64_XMMM32:4,
       Code.CVTTSD2SI_R32_XMMM64:8,Code.CVTTSD2SI_R64_XMMM64:8}
BYTE_SHIFT={Code.PSRLDQ_XMM_IMM8,Code.PSLLDQ_XMM_IMM8}
LANES.update(TRUNC,BYTE_SHIFT,{Code.CVTPS2PD_XMM_XMMM64})

def packed_float(i,dst):
    op=PACKED[i.code]
    lines=['V result={0};for(W k=0;k<4;k++){',
           'float y=((F)b)[k];if(!__builtin_isfinite(y))return 0;']
    if op=='sqrt':
        lines.append('if(y<0)return 0;float v=__builtin_sqrtf(y);W bits;__builtin_memcpy(&bits,&v,4);result[k]=bits;')
    else:
        lines.append('float x=((F)a)[k];if(!__builtin_isfinite(x))return 0;')
        if op=='cmp':
            # Legacy SSE uses only the low three predicate bits. With finite
            # inputs unordered is false and ordered is true.
            cond=('x==y','x<y','x<=y','0','x!=y','x>=y','x>y','1')[i.immediate8&7]
            lines.append(f'result[k]=0u-(W)({cond});')
        else:
            # Ties, including +/-0, select the second operand bit-for-bit.
            lines.append(f'result[k]=x{op}y?a[k]:b[k];')
    return lines+[f'}}g->v[{dst}][0]=result;']

def transfer(i):
    from integer import operand
    width=(TO_XMM if i.code in TO_XMM else FROM_XMM)[i.code]
    lines=['U bits=0;']
    if i.op1_kind==K.MEMORY:
        lines.append(f'const B *p=readable(g,{address(i)},{width});if(!p)return 0;__builtin_memcpy(&bits,p,{width});')
    elif R.XMM0<=i.op1_register<=R.XMM15:
        lines.append(f'__builtin_memcpy(&bits,&g->v[{i.op1_register-R.XMM0}][0],{width});')
    else:lines.append('bits='+operand(i.op1_register)[1]+';')
    if i.op0_kind==K.MEMORY:
        lines.append(f'if(!store_guest(g,{address(i)},bits,{width}))return 0;')
    elif R.XMM0<=i.op0_register<=R.XMM15:
        dst=i.op0_register-R.XMM0
        lines.append(f'g->v[{dst}][0]=(V){{(W)bits,(W)(bits>>32),0,0}};')
    else:lines.append(operand(i.op0_register)[2]('bits'))
    return lines

def lanes(i):
    if i.code in TO_XMM or i.code in FROM_XMM:return transfer(i)
    if i.code in TRUNC:
        from integer import operand
        width,_,put=operand(i.op0_register)
        n=TRUNC[i.code]
        t='float' if n==4 else 'double'
        signed='int' if width==4 else 'long long'
        if i.op1_kind==K.MEMORY:
            lines=[f'const B *p=readable(g,{address(i)},{n});if(!p)return 0;']
        else:
            lines=[f'const B *p=(const B*)&g->v[{i.op1_register-R.XMM0}][0];']
        limit=f'0x1p{8*width-1}'
        return lines+[f'{t} x;__builtin_memcpy(&x,p,{n});',
                      f'if(!(x>=-{limit} && x<{limit}))return 0;',put(f'({signed})x')]
    dst=i.op0_register-R.XMM0
    require(0<=dst<16)
    if i.code in BYTE_SHIFT:
        n=min(i.immediate8,16)
        left=i.code==Code.PSLLDQ_XMM_IMM8
        return [f'V x={{0}};__builtin_memcpy((B*)&x+{n if left else 0},'
                f'(B*)&g->v[{dst}][0]+{0 if left else n},{16-n});g->v[{dst}][0]=x;']
    if i.code in CONVERT:
        from integer import operand,load
        n,t=CONVERT[i.code]
        lines=[]
        src=load(lines,address(i),n) if i.op1_kind==K.MEMORY else operand(i.op1_register)[1]
        signed='int' if n==4 else 'long long'
        return lines+[f'{t} v=({t})({signed})({src});__builtin_memcpy(&g->v[{dst}][0],&v,sizeof v);']
    fp=i.code in FLOAT_OP
    lines=[f'V a=g->v[{dst}][0],b={{0}};']
    if i.op1_kind==K.MEMORY:
        n=COMPARE.get(i.code,8 if i.code in DOUBLE or i.code==Code.CVTPS2PD_XMM_XMMM64 else 4 if fp else 16)
        lines.append(f'U p={address(i)};const B *src=readable(g,p,{n});if(!src)return 0;')
        if n==16:lines.append('if(p&15)return 0;')
        lines.append(f'__builtin_memcpy(&b,src,{n});')
    else:
        src=i.op1_register-R.XMM0
        require(0<=src<16)
        lines.append(f'b=g->v[{src}][0];')
    if i.code==Code.CVTPS2PD_XMM_XMMM64:
        return lines+['F v=(F)b;if(!__builtin_isfinite(v[0])||!__builtin_isfinite(v[1]))return 0;',
                      f'double pair[2]={{v[0],v[1]}};__builtin_memcpy(&g->v[{dst}][0],pair,16);']
    if i.code in PACKED:return lines+packed_float(i,dst)
    if i.code in AND_NOT:return lines+[f'g->v[{dst}][0]=~a&b;']
    if i.code==Code.CVTDQ2PS_XMM_XMMM128:
        return lines+[f'g->v[{dst}][0]=(V)(F){{'+','.join(f'(float)(int)b[{k}]' for k in range(4))+'};']
    if i.code in DOUBLE:
        op=DOUBLE[i.code]
        lines.extend(['double x,y;__builtin_memcpy(&x,&a,8);__builtin_memcpy(&y,&b,8);',
                      'if(!__builtin_isfinite(x)||!__builtin_isfinite(y))return 0;'])
        if op=='/':lines.append('if(y==0)return 0;')
        return lines+[f'double v=x{op}y;__builtin_memcpy(&g->v[{dst}][0],&v,8);']
    if i.code in COMPARE:
        n=COMPARE[i.code]
        t='float' if n==4 else 'double'
        return lines+[f'{t} x,y;__builtin_memcpy(&x,&a,{n});__builtin_memcpy(&y,&b,{n});',
                      'if(__builtin_isnan(x)||__builtin_isnan(y))return 0;',
                      'g->z=x==y;g->c=x<y;g->o=g->s=0;']
    if fp:
        # MXCSR traps, non-finite operands and NaN payload selection not modeled.
        op=FLOAT_OP[i.code]
        lines.append('float x=((F)a)[0],y=((F)b)[0];if(!__builtin_isfinite(y))return 0;')
        if op=='sqrt':
            lines.append('if(y<0)return 0;float v=__builtin_sqrtf(y);')
        else:
            lines.append('if(!__builtin_isfinite(x))return 0;')
            if op=='/':lines.append('if(y==0)return 0;')
            if op in ('<','>'):lines.append(f'float v=x{op}y?x:y;')
            else:lines.append(f'float v=x{op}y;')
        lines.append(f'__builtin_memcpy(&g->v[{dst}][0],&v,4);')
        return lines
    if i.code in (SHUF,PSHUF):
        indices=[((i.immediate8>>(2*k))&3)+(4 if k>=2 or i.code==PSHUF else 0) for k in range(4)]
    else:indices=PERMUTE[i.code]
    expr=','.join(f'{"ab"[k//4]}[{k%4}]' for k in indices)
    return lines+[f'g->v[{dst}][0]=(V){{{expr}}};']
