"""Packed SSE translations in an ARM64 emulator against this computer's x86 CPU.

Every instruction is encoded here from a fixed operand set. No guest or third-party
bytes are executed. Set AOT_LD64 to ld64.lld. Requires an x86-64 host with AVX.
"""
import ctypes,itertools,mmap,os,random,struct,subprocess
from collections import Counter
from pathlib import Path
from iced_x86 import (Code,Encoder,Instruction,MemoryOperand,MemorySizeExt,OpCodeInfo,
                      OpCodeOperandKind as O,Register as R)
import lief,unicorn as u
from unicorn import arm64_const as arm
import packed
from blocks import compile_body,HEADER
from lanes import ESTIMATE

# Both ABIs keep R8, R9, RAX, XMM0 and XMM1 volatile.
REC=128
SETUP='4989c8 4989d1' if os.name=='nt' else '4989f8 4989f1'
LOAD='c4c17e6f00 c4c17e6f4820 498b4040'
SAVE='c4c17e7f00 c4c17e7f4820 49894040 c5f877 c3'
MAXIMUM=1024

def forms(code):
    """Yield (bytes, uses memory, immediate) for register, aliased and memory operands."""
    info=OpCodeInfo(code)
    kinds=[info.op_kind(n) for n in range(info.op_count)]
    imm=kinds[-1]==O.IMM8
    if imm:kinds.pop()
    lane=packed.SHIFT.get(code)
    if not imm:values=[None]
    elif lane:values=sorted({0,1,3,8*lane[0]-1,8*lane[0],8*lane[0]+1,127,128,255})
    elif code==Code.SHUFPD_XMM_XMMM128_IMM8:values=[0,1,2,3,0xfd]
    elif code in packed.SHUFFLE:values=[0,0x1b,0x4e,0x93,0xb1,0xe4,0xff,0x27]
    else:
        n=16//(packed.EXTRACT.get(code) or packed.INSERT[code])
        values=[*range(n),n,255]
    choices=[]
    for pos,kind in enumerate(kinds):
        if kind==O.XMM_REG:choices.append([R.XMM0])
        elif kind==O.XMM_RM:choices.append([R.XMM0])
        elif kind==O.XMM_OR_MEM:choices.append([R.XMM1,R.XMM0,None])
        elif kind in (O.R32_OR_MEM,O.R32_REG,O.R32_RM):choices.append([R.EAX]+[None]*(kind==O.R32_OR_MEM))
        elif kind in (O.R64_OR_MEM,O.R64_REG,O.R64_RM):choices.append([R.RAX]+[None]*(kind==O.R64_OR_MEM))
        elif kind==O.MEM:choices.append([None])
        else:raise ValueError((info,kind))
    for ops in itertools.product(*choices):
        for value in values:
            shape='_'.join('mem' if r is None else 'reg' for r in ops)
            args=[MemoryOperand(R.R9) if r is None else r for r in ops]
            if value is not None:
                shape+='_u32'
                args.append(value)
            enc=Encoder(64)
            enc.encode(getattr(Instruction,'create_'+shape)(code,*args),0)
            yield enc.take_buffer(),None in ops

class Native:
    def __init__(self):
        # Refuse to guess about the host: AVX state is saved and restored below.
        if os.name=='nt':
            k=ctypes.windll.kernel32
            if not k.IsProcessorFeaturePresent(39):raise RuntimeError('AVX unavailable')
        elif ' avx ' not in Path('/proc/cpuinfo').read_text():raise RuntimeError('AVX unavailable')
        if os.name=='nt':
            # A Windows mmap section is not executable, so VirtualProtect cannot make it so.
            k.VirtualAlloc.argtypes=(ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint32,ctypes.c_uint32)
            k.VirtualAlloc.restype=ctypes.c_void_p
            self.at=k.VirtualAlloc(None,4096,0x3000,0x40)
            if not self.at:raise ctypes.WinError()
            self.code=(ctypes.c_ubyte*4096).from_address(self.at)
        else:
            self.code=mmap.mmap(-1,4096,prot=7)
            self.at=ctypes.addressof(ctypes.c_char.from_buffer(self.code))
        self.fn=ctypes.CFUNCTYPE(None,ctypes.c_void_p,ctypes.c_void_p)(self.at)
        self.buffer=ctypes.create_string_buffer(REC*MAXIMUM+64)
        self.data=(ctypes.addressof(self.buffer)+63)&~63

    def __call__(self,insn,records):
        body=bytes.fromhex(SETUP+LOAD)+insn+bytes.fromhex(SAVE)
        self.code[:len(body)]=body
        ctypes.memmove(self.data,records,len(records))
        for at in range(self.data,self.data+len(records),REC):self.fn(at,at+96)
        return ctypes.string_at(self.data,len(records))

RUNNER="""
typedef struct {V v[4];U rax,status;B mem[48];} Rec;
void *memset(void *p,int c,unsigned long n){volatile B *q=p;while(n--)*q++=(B)c;return p;}
void *memcpy(void *p,const void *s,unsigned long n){volatile B *q=p;const B *t=s;while(n--)*q++=*t++;return p;}
void bzero(void *p,unsigned long n){memset(p,0,n);}
static int dispatch(Guest *g,W k){switch(k){%s default:return 0;}}
void batch(W k,Rec *rec,W n,U pointer){
    for(;n--;rec++){
        Guest g={.base=0x10000,.mem=rec->mem,.size=48,.budget=8};
        for(W j=0;j<4;j++)g.v[j/2][j&1]=rec->v[j];
        g.r[0]=rec->rax;g.r[9]=pointer;
        rec->status=dispatch(&g,k);
        for(W j=0;j<4;j++)rec->v[j]=g.v[j/2][j&1];
        rec->rax=g.r[0];
    }
}
"""

class Translated:
    def __init__(self,tag,codes):
        out=Path('.local')/tag
        out.mkdir(parents=True,exist_ok=True)
        with (out/'native.c').open('w') as stream:
            stream.write(HEADER)
            for k,raw in enumerate(codes):stream.write(compile_body(raw+b'\xc3',f'case{k}'))
            stream.write(RUNNER%''.join(f'case {k}:return case{k}(g);' for k in range(len(codes))))
        zig=Path('.tools')/'ziglang'/('zig.exe' if os.name=='nt' else 'zig')
        subprocess.run([str(zig),'cc','-target','aarch64-ios','-O1','-g0','-ffp-contract=off','-ffreestanding',
            '-fno-stack-protector','-fno-vectorize','-fno-slp-vectorize','-fno-jump-tables','-w',
            '-c',str(out/'native.c'),'-o',str(out/'native.o')],check=True)
        subprocess.run([os.environ.get('AOT_LD64','ld64.lld'),'-arch','arm64','-platform_version','ios',
            '17.0','17.0','-dylib',str(out/'native.o'),'-o',str(out/'native.dylib')],check=True)
        image=lief.parse(str(out/'native.dylib'))
        text=image.get_segment('__TEXT')
        assert not text.virtual_address and all(s.name in ('__TEXT','__LINKEDIT') for s in image.segments)
        self.cpu=cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        self.start,self.data,self.stop=0x100000000,0x500000,0x700000
        cpu.mem_map(self.start,(text.virtual_size+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_write(self.start,bytes(text.content))
        cpu.mem_map(self.data,self.stop-self.data)
        self.entry=self.start+image.get_symbol('_batch').value

    def __call__(self,k,records,pointer=0x10010):
        cpu=self.cpu
        cpu.mem_write(self.data,records)
        for reg,value in ((arm.UC_ARM64_REG_X0,k),(arm.UC_ARM64_REG_X1,self.data),
                          (arm.UC_ARM64_REG_X2,len(records)//REC),(arm.UC_ARM64_REG_X3,pointer),
                          (arm.UC_ARM64_REG_SP,self.stop-16),(arm.UC_ARM64_REG_LR,self.stop)):cpu.reg_write(reg,value)
        cpu.emu_start(self.entry,self.stop)
        assert cpu.reg_read(arm.UC_ARM64_REG_PC)==self.stop
        return bytes(cpu.mem_read(self.data,len(records)))

def inputs(code,rng,n=96):
    """Random bytes, lane boundary values and, for shifts by XMM, 64-bit counts."""
    out=bytearray()
    for k in range(n):
        rec=bytearray(rng.randbytes(REC))
        if k%2:
            w=rng.choice((1,2,4,8))
            top=1<<(8*w-1)
            edge=(0,1,2,top-1,top,top+1,2*top-1,2*top-2)
            fill=lambda size:b''.join(rng.choice(edge).to_bytes(w,'little') for _ in range(size//w))
            rec[:]=fill(REC)
            if k%8==1:rec[32:48]=rec[96:112]=rec[:16]
        if code in packed.SHIFT and k%6:
            count=rng.choice((0,1,2,7,8,9,15,16,17,31,32,33,63,64,65,255,256,1<<32,(1<<32)+1,1<<63))
            rec[32:40]=rec[96:104]=count.to_bytes(8,'little')
        out+=rec
    return bytes(out)

def same(got,want):
    """Everything except the status word, which only the translation writes."""
    return got[:72]==want[:72] and got[80:]==want[80:]

def packed_check(rng,cpu):
    codes=sorted(packed.OPS|packed.INSERT.keys()|packed.EXTRACT.keys())
    names={v:k for k,v in vars(Code).items() if isinstance(v,int)}
    cases=[(code,raw,memory) for code in codes for raw,memory in forms(code)]
    arm64=Translated('packed',[raw for _,raw,_ in cases])
    failed=Counter()
    compared=refused=0
    for k,(code,raw,memory) in enumerate(cases):
        records=inputs(code,rng)
        want=cpu(raw,records)
        got=arm64(k,records)
        for at in range(0,len(records),REC):
            compared+=1
            status=int.from_bytes(got[at+72:at+80],'little')
            if status!=1 or not same(got[at:at+REC],want[at:at+REC]):
                if not failed[names[code]]:
                    print(names[code],raw.hex(),'status',status,'\n in',records[at:at+REC].hex(),
                          '\nx86',want[at:at+REC].hex(),'\narm',got[at:at+REC].hex())
                failed[names[code]]+=1
        if not memory:continue
        # Outside the guest range nothing may be read or written.
        one=records[:REC]
        got=arm64(k,one,0x10030)
        assert not got[72] and same(got,one),('out of range',names[code])
        n=MemorySizeExt.size(OpCodeInfo(code).memory_size)
        got=arm64(k,one,0x10011)
        assert got[72]==(n<16),('alignment',names[code],n)
        if n==16:assert same(got,one)
        refused+=1+(n==16)
    print('packed:',len(codes),'forms',len(cases),'encodings',compared,'native comparisons',
          sum(failed.values()),'mismatches',refused,'refusals checked')
    assert not failed,failed

def number(bits):return struct.unpack('<f',struct.pack('<I',bits))[0]

def estimate_check(rng,cpu):
    """Intel and AMD tables differ, so check the documented bound, not equal bits.
    Zero, infinity, NaN and subnormal inputs must match this CPU exactly."""
    bound=1.5*2**-12
    values=[s|(e<<23)|m for s in (0,1<<31) for e in range(256)
            for m in [0,1,2,0x3fffff,0x400000,0x400001,0x7ffffe,0x7fffff]+[rng.randrange(1<<23) for _ in range(24)]]
    values+=[0]*(-len(values)%4)
    base=bytearray()
    for at in range(0,len(values),4):
        lanes=struct.pack('<4I',*values[at:at+4])
        rec=bytearray(rng.randbytes(REC))
        rec[32:48]=rec[96:112]=lanes
        base+=rec
    codes=sorted(ESTIMATE)
    names={v:k for k,v in vars(Code).items() if isinstance(v,int)}
    cases=[(code,raw) for code in codes for raw,_ in forms(code)]
    arm64=Translated('estimate',[raw for _,raw in cases])
    for k,(code,raw) in enumerate(cases):
        lanes,root=ESTIMATE[code]
        alias=raw[-1]==0xc0
        records=bytearray(base)
        if alias:
            for at in range(0,len(records),REC):records[at:at+16]=records[at+32:at+48]
        worst=[0.,0.]
        special=Counter()
        bad=[]
        for lot in range(0,len(records),REC*MAXIMUM):
            part=bytes(records[lot:lot+REC*MAXIMUM])
            want=cpu(raw,part)
            got=arm64(k,part)
            for at in range(0,len(part),REC):
                assert got[at+72]==1
                source=struct.unpack_from('<4I',part,at+32)
                x=struct.unpack_from('<4I',want,at)
                a=struct.unpack_from('<4I',got,at)
                assert got[at+4*lanes:at+72]==want[at+4*lanes:at+72] and got[at+80:at+REC]==want[at+80:at+REC]
                for bits,native,mine in zip(source[:lanes],x,a):
                    exact=None
                    mag=bits&0x7fffffff
                    if 0x00800000<=mag<0x7f800000 and not (root and bits>>31):
                        v=number(bits)
                        exact=v**-.5 if root else 1/v
                    if exact is None or (abs(exact)<2**-126):
                        special['same' if native==mine else 'different']+=1
                        if native!=mine:bad.append((hex(bits),hex(native),hex(mine)))
                        continue
                    # Near 2**126 the CPU may flush a barely normal reciprocal to zero.
                    if not root and not native&0x7fffffff and mag>=0x7e7ff400:
                        special['near limit']+=1
                        if abs(number(mine)/exact-1)>bound:bad.append((hex(bits),hex(native),hex(mine)))
                        continue
                    errors=[abs(number(r)/exact-1) for r in (native,mine)]
                    worst=[max(p) for p in zip(worst,errors)]
                    if errors[1]>bound:bad.append((hex(bits),hex(native),hex(mine)))
        print(names[code],raw.hex(),'worst relative error: x86 %.3g, translated %.3g, allowed %.3g'%(*worst,bound),
              dict(special),'bad',len(bad),bad[:6])
        assert not bad

if __name__=='__main__':
    rng=random.Random(521)
    cpu=Native()
    packed_check(rng,cpu)
    estimate_check(rng,cpu)
