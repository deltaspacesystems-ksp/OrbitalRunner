"""Compare translated EXE blocks with x86 in isolated host emulators."""
import json, struct, random, sys
from pathlib import Path
from iced_x86 import Decoder, RflagsBits, EncodingKind, Register as R, Mnemonic as M, RegisterExt, MemorySizeExt
from lanes import PERMUTE, PSHUF, SHUF
import lief, unicorn as u
from unicorn import x86_const as X, arm64_const as A

out=Path('.local')
profile='--profile' in sys.argv
if profile:out=out/sys.argv[sys.argv.index('--profile')+1]
indirect='--indirect' in sys.argv
linked=indirect or '--linked' in sys.argv
stem='indirect' if indirect else 'linked' if linked else 'blocks'
prefix='link' if linked else 'block'
archive='--archive' in sys.argv
if archive:
    if not profile or linked:raise ValueError('Use a module profile')
    from graph import check_tag
    directory=check_tag(sys.argv[sys.argv.index('--archive')+1])
    if json.loads((directory/'manifest.json').read_text())['sha']!=json.loads((out/'profile.json').read_text())['sha']:
        raise ValueError('Archive and sample are from different images')
linked_image=archive or '--linker' in sys.argv
binary=directory/'link-test.dylib' if archive else out/(stem+'.o')
if linked_image and not archive:
    import subprocess
    dest=out/(stem+'.dylib')
    subprocess.run([sys.argv[sys.argv.index('--linker')+1],'-arch','arm64','-platform_version','ios',
                    '17.0','17.0','-dylib',str(binary),'-o',str(dest)],check=True)
    binary=dest
obj=lief.parse(str(binary))
section=obj.get_section('__text')
# Resolve only local branch relocations inside this object's text section.
# No external functions or system libraries are called by the emulators.
text=None if linked_image else bytearray(section.content)
for rel in section.relocations:
    if rel.type.name!='BRANCH26' or not rel.has_symbol or rel.symbol.numberof_sections!=1:
        raise ValueError(f'Unsupported relocation: {rel}')
    at=rel.address-section.offset
    to=rel.symbol.value-section.virtual_address
    assert 0<=at<=len(text)-4 and 0<=to<len(text) and at%4==to%4==0
    insn,=struct.unpack_from('<I',text,at)
    assert insn in (0x94000000,0x14000000) and -(1<<27)<=to-at<(1<<27)
    struct.pack_into('<I',text,at,insn|(((to-at)//4)&0x3ffffff))
symbols={s.name:s.value for s in obj.symbols}
blocks=json.loads((out/(stem+'.json' if linked else 'regions.txt')).read_text())
source=(out/(stem+'.c')).read_text()
bodies=source.split('int '+prefix)[1:]
if 'static int run_module(' in source:
    bodies=[source[source.index('static __attribute__((noinline)) int unit'):]]*len(bodies)
assert len(bodies)==len(blocks)
arm,mem,state,stop=0x100000,0x500000,0x700000,0x780000
a=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
x=u.Uc(u.UC_ARCH_X86,u.UC_MODE_64)
if linked_image:
    seg=obj.get_segment('__TEXT')
    if seg.virtual_address or any(s.name not in ('__TEXT','__LINKEDIT') for s in obj.segments):
        raise ValueError('Expected position independent code with no external data')
    arm=0x300000000
    # A linked module can be hundreds of MB. Fetch only pages visited by tests.
    contents=seg.content
    def page(cpu,access,addr,n,value,user):
        off=(addr-arm)&~4095
        if not 0<=off<len(contents):return False
        cpu.mem_map(arm+off,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_write(arm+off,bytes(contents[off:off+4096]))
        return True
    a.hook_add(u.UC_HOOK_MEM_READ_UNMAPPED|u.UC_HOOK_MEM_FETCH_UNMAPPED,page)
else:
    a.mem_map(arm,(len(text)+4095)&~4095)
    a.mem_write(arm,bytes(text))
a.mem_map(state,0x100000)
size=0x4000
for cpu in (a,x):cpu.mem_map(mem,size)
image=0x140000000
image_size=0
if profile:
    image=json.loads((out/'profile.json').read_text())['base']
    raw_image=(out/'image.bin').read_bytes()
    image_size=len(raw_image)
    for cpu in (x,a):
        cpu.mem_map(image,(image_size+4095)&~4095)
        cpu.mem_write(image,raw_image)
        cpu.mem_protect(image,(image_size+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
else:
    x.mem_map(image,0x8000000)
regs=[getattr(X,'UC_X86_REG_R'+s) for s in 'AX CX DX BX SP BP SI DI 8 9 10 11 12 13 14 15'.split()]
pattern=sys.argv[sys.argv.index('--pattern')+1] if '--pattern' in sys.argv else 'random'
if pattern not in ('random','pointers','aligned','zero'):raise ValueError(pattern)
rng=random.Random(137)
ref=rng.randbytes(size)
if pattern=='pointers':ref=struct.pack('<Q',mem+size//2)*(size//8)
if pattern=='zero':ref=bytes(size)
vec=bytes(512)
def visit(cpu,addr,n,_):
    global depth,finished,undefined_of,undefined_zs,legacy_only,hit_target
    if addr==expected_target:hit_target=True
    if watch_flags or watch_vectors:
        op=Decoder(64,bytes(cpu.mem_read(addr,n))).decode()
        if op.encoding!=EncodingKind.LEGACY:legacy_only=False
        if op.code in PERMUTE or op.code in (SHUF,PSHUF):
            shuffled.add(op.op0_register-R.XMM0)
        tracked=RflagsBits.ZF|RflagsBits.SF|RflagsBits.CF
        if op.mnemonic in (M.ROL,M.ROR,M.SHL,M.SAL,M.SAR,M.SHR):
            bits=8*(RegisterExt.size(op.op0_register) if op.op0_register else MemorySizeExt.size(op.memory_size))
            count=(cpu.reg_read(X.UC_X86_REG_CL) if op.op1_register==R.CL else op.immediate(1))&(63 if bits==64 else 31)
            if count:
                undefined_of=count!=1
                undefined_zs &= ~op.rflags_modified
                if count>=bits and op.mnemonic in (M.SHL,M.SAL,M.SHR):undefined_zs |= RflagsBits.CF
        else:
            if op.rflags_modified & RflagsBits.OF:
                undefined_of=bool(op.rflags_undefined & RflagsBits.OF)
            if op.rflags_modified & tracked:
                undefined_zs=(undefined_zs&~op.rflags_modified)|(op.rflags_undefined&tracked)
    if n<=3 and bytes(cpu.mem_read(addr,n)) in (b'\xc3',b'\xf2\xc3',b'\xf3\xc3',b'\xc2\0\0'):
        if not depth:
            finished=True
            cpu.emu_stop()
        else:depth-=1
    elif Decoder(64,bytes(cpu.mem_read(addr,n))).decode().mnemonic==M.CALL:
        depth+=1
x.hook_add(u.UC_HOOK_CODE,visit)
ok=skipped=imports=0
passes=[]
uncertain=[]
native=None
native_count=0
cas_count=0
if '--native-sse' in sys.argv:
    if out!=Path('.local/isa') or not profile:raise ValueError('Only for original fixtures')
    from native_sse import build
    native=build()
original_ref=ref
for (rva,raw),body in zip(blocks.items(),bodies):
    if 'win_' in body and 'static int run_module(' not in source:
        imports+=1
        continue
    if linked:
        entry=int(rva)
        if indirect:idx,is_mem,disp,call,raw=raw
        for pc,code in raw.items(): x.mem_write(int(pc),bytes.fromhex(code))
    else:
        entry=image+int(rva)
        if not profile:x.mem_write(entry,bytes.fromhex(raw))
    inputs=[mem+0x2000+rng.randrange(-128,128) for _ in regs]
    if pattern!='random':
        inputs=[mem+0x2000+16*j for j in range(len(regs))]
    inputs[4]=mem+0x2000
    expected_target=None
    hit_target=False
    if profile and isinstance(raw,dict) and 'table' in raw:
        seed=bytearray(original_ref)
        struct.pack_into('<Q',seed,inputs[1]-mem,raw['table'])
        ref=bytes(seed)
        expected_target=raw['target']
    if indirect:
        target=0x147f00000
        if is_mem:
            seed=bytearray(size)
            struct.pack_into('<Q',seed,inputs[idx]-mem+disp,target)
            ref=bytes(seed)
        else: inputs[idx]=target
    for reg,val in zip(regs,inputs):x.reg_write(reg,val)
    x.reg_write(X.UC_X86_REG_EFLAGS,2)
    if 'g->v[' in body:
        vec=rng.randbytes(512)
        for j in range(16):
            x.reg_write(X.UC_X86_REG_YMM0+j,int.from_bytes(vec[j*32:j*32+32],'little'))
    for cpu in (x,a):cpu.mem_write(mem,ref)
    a.mem_write(state,struct.pack('<16Q',*inputs)+vec+struct.pack('<3Q5I4x4Q',mem,size,1000,0,0,0,0,0,mem,image if profile else 0,image,image_size))
    a.reg_write(A.UC_ARM64_REG_X0,state)
    a.reg_write(A.UC_ARM64_REG_LR,stop)
    a.reg_write(A.UC_ARM64_REG_SP,stop-16)
    if archive:a.reg_write(A.UC_ARM64_REG_X1,entry)
    a.emu_start(arm+symbols['_run_module' if archive else '_'+prefix+rva],stop,count=2000000 if archive else 50000)
    assert a.reg_read(A.UC_ARM64_REG_PC)==stop,rva
    if any(a.mem_read(state+684,4)):
        imports+=1
        continue
    if not a.reg_read(A.UC_ARM64_REG_X0):
        skipped+=1
        continue
    watch_vectors='g->v[' in body
    legacy_only=True
    shuffled=set()
    watch_flags="no_of=1;" in body or "no_zs=(" in body or "no_of=n" in body
    undefined_zs=False
    undefined_of=False
    depth=0
    finished=False
    x.emu_start(entry,stop,count=1001)
    assert finished, rva
    assert expected_target is None or hit_target,('missing target',rva)
    expected_regs=[x.reg_read(r) for r in regs]
    if native:
        # Unicorn clears high RAX even when CMPXCHG succeeds. Only override
        # for the original fixed MOV/CMPXCHG fixture after native verification.
        case=raw_image[int(rva):int(rva)+18]
        if case[:2]==bytes.fromhex('48b8') and case[10:]==bytes.fromhex('488901 f00fb111 c3'):
            value=struct.unpack_from('<Q',case,2)[0]
            actual_rax,actual_mem=native.cas32(value,inputs[2])
            assert expected_regs[0]&0xffffffff==actual_rax&0xffffffff
            assert x.mem_read(inputs[1],8)==struct.pack('<Q',actual_mem)
            expected_regs[0]=actual_rax
            cas_count+=1
    assert a.mem_read(state,128)==struct.pack('<16Q',*expected_regs),('regs',rva)
    assert a.mem_read(mem,size)==x.mem_read(mem,size),('memory',rva)
    flags=x.reg_read(X.UC_X86_REG_EFLAGS)
    got=struct.unpack('<4I',a.mem_read(state+640+24,16))
    want=tuple((flags>>k)&1 for k in (6,7,0,11))
    compare=3 if undefined_of else 4
    bits=(RflagsBits.ZF,RflagsBits.SF,RflagsBits.CF,RflagsBits.OF)
    assert all(got[k]==want[k] for k in range(compare) if not undefined_zs&bits[k]),('flags',rva,got,want)
    partial=False
    if watch_vectors:
        for j in range(16):
            expected=x.reg_read(X.UC_X86_REG_YMM0+j).to_bytes(32,'little')
            if native and j==0:
                offset=inputs[1]-mem
                verified=native(int(rva),raw_image,vec,ref[offset:offset+16])
                if verified is not None:
                    assert verified[:16]==expected[:16] and verified[16:]==vec[16:32]
                    expected=verified
                    native_count+=1
            actual=a.mem_read(state+128+j*32,32)
            if actual!=expected:
                # Quarantine only the exact legacy SSE discrepancy reproduced
                # with the independent native tests. Never count it as a pass.
                if (legacy_only and j in shuffled and actual[:16]==expected[:16]
                        and actual[16:]==vec[32*j+16:32*j+32] and not native):
                    partial=True
                else:
                    raise AssertionError(('vector',rva,j))
    if partial:
        uncertain.append(rva)
        continue
    ok+=1
    passes.append(rva)
if profile:
    if archive:
        out=directory/out.name
        out.mkdir(exist_ok=True)
    (out/('uncertain-'+pattern+'.json')).write_text(json.dumps(uncertain))
    (out/('passed-'+pattern+'.json')).write_text(json.dumps(passes))
if native:print('Native SSE comparisons:',native_count,'native CMPXCHG:',cas_count)
print(pattern,'match',ok,'rejected at runtime',skipped,'imports excluded',imports,'SSE inconclusive',len(uncertain))
