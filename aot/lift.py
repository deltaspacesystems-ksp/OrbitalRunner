"""Translate a bounded subset of x86-64 leaf bodies into freestanding C."""
from iced_x86 import (Decoder, Register as R, RegisterExt as RE, Mnemonic as M,
                      OpKind as K, MemorySizeExt)

HEADER = """
typedef unsigned long long U;
typedef unsigned int W;
_Static_assert(sizeof(U)==8 && sizeof(W)==4, "integer widths");
"""
OPS = {M.ADD: '+', M.SUB: '-', M.AND: '&', M.OR: '|', M.XOR: '^'}
IMM = (K.IMMEDIATE32, K.IMMEDIATE64, K.IMMEDIATE8TO32,
       K.IMMEDIATE8TO64, K.IMMEDIATE32TO64)

class Unsupported(ValueError):
    pass

def require(test):
    if not test:
        raise Unsupported

def reg(r):
    n = RE.full_register(r) - R.RAX
    require(0 <= n < 16 and RE.size(r) in (4,8))
    return f'r[{n}]'

def address(i):
    if i.is_ip_rel_memory_operand and not i.has_segment_prefix:
        return f'({i.ip_rel_memory_address}ULL)'
    require(not i.has_segment_prefix)
    if i.memory_base==R.NONE:
        require(i.memory_displ_size==8)
        a='0ULL'
    else:
        require(RE.size(i.memory_base)==8)
        a = reg(i.memory_base)
    if i.memory_index != R.NONE:
        require(RE.size(i.memory_index)==8)
        a += f'+{reg(i.memory_index)}*{i.memory_index_scale}ULL'
    return f'({a}+{i.memory_displacement}ULL)'

def translate(raw, name):
    lines = []
    end = False
    for i in Decoder(64,raw):
        require(not end and not i.has_lock_prefix and not i.is_invalid)
        m = i.mnemonic
        if m == M.RET:
            require(i.op_count==0 and i.len==1)
            end = True
            continue
        require(i.op_count==2 and i.op0_kind==K.REGISTER)
        dest = reg(i.op0_register)
        width = RE.size(i.op0_register)
        cast = '(W)' if width==4 else '(U)'
        if m == M.LEA and i.op1_kind==K.MEMORY:
            src = address(i)
        elif i.op1_kind==K.MEMORY and m in (M.MOV,M.MOVZX):
            size = MemorySizeExt.size(i.memory_size)
            require(size in (1,2,4,8))
            require(not i.is_ip_rel_memory_operand)
            a = address(i)
            lines.append(f'  if ({a} - base > length || length - ({a} - base) < {size}) return 0;')
            src = '(' + '|'.join(f'((U)mem[{a}-base+{j}]<<{j*8})' for j in range(size)) + ')'
        elif i.op1_kind==K.REGISTER:
            src = reg(i.op1_register)
        elif i.op1_kind in IMM:
            src = f'{i.immediate(1)}ULL'
        else:
            raise Unsupported
        if m in OPS:
            src = f'{dest} {OPS[m]} {src}'
        else:
            require(m in (M.MOV,M.MOVZX,M.LEA))
        lines.append(f'  {dest} = {cast}({src});')
    require(end and lines)
    return (f'__attribute__((noinline)) int {name}(U *r,const unsigned char *mem,U base,U length) {{\n'
            + '\n'.join(lines) + '\n  return 1;\n}\n')

if __name__ == '__main__':
    # Original fixture: mov eax,ecx / add eax,edx / xor eax,0x55 / ret
    print(HEADER + translate(bytes.fromhex('89 c8 01 d0 83 f0 55 c3'),'fixture'))
    print("""
int orbital_test(void) {
    U r[16]={0};
    r[1]=0xffffffffULL; r[2]=43;
    return fixture(r,0,0,0) && r[0]==(42^0x55);
}
""")


