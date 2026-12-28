"""Differential checks of register outputs before x86 RET. Host testing only."""
from pathlib import Path
import struct, random, lief, unicorn as u
from unicorn import x86_const as X, arm64_const as A

obj = lief.parse('.local/ios.o')
assert not list(obj.get_section('__text').relocations)
symbols = {s.name:s.value for s in obj.symbols}
raws = Path('.local/cases.txt').read_text().splitlines()
BASE, DATA, STATE, END = 0x100000, 0x400000, 0x900000, 0x980000
size = 0x200000
x = u.Uc(u.UC_ARCH_X86,u.UC_MODE_64)
a = u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
for cpu in (x,a):
    cpu.mem_map(BASE,0x200000)
    cpu.mem_map(DATA,size)
    cpu.mem_map(STATE,0x100000)
a.mem_write(BASE,bytes(obj.get_section('__text').content))
regs = [getattr(X,'UC_X86_REG_R'+s) for s in 'AX CX DX BX SP BP SI DI 8 9 10 11 12 13 14 15'.split()]
rng = random.Random(57)
ok, skipped, seen = 0,0,set()
for mode in range(3):
    mid = DATA + size//2
    mem = struct.pack('<Q',mid)*(size//8) if mode==0 else rng.randbytes(size)
    for cpu in (x,a):
        cpu.mem_write(DATA,mem)
    for n,raw in enumerate(raws):
        body = bytes.fromhex(raw)
        addr = BASE + n*128
        if mode==0:
            x.mem_write(addr,body)
        inputs = [mid if mode==0 else mid+rng.randrange(-512,512) if mode==1 else rng.getrandbits(64) for _ in regs]
        for r,v in zip(regs,inputs):
            x.reg_write(r,v)
        a.mem_write(STATE,struct.pack('<16Q',*inputs))
        for k,v in enumerate([STATE,DATA,DATA,size]):
            a.reg_write(A.UC_ARM64_REG_X0+k,v)
        a.reg_write(A.UC_ARM64_REG_LR,END)
        a.reg_write(A.UC_ARM64_REG_SP,END-16)
        a.emu_start(BASE+symbols['_leaf'+str(n)],END,count=1024)
        assert a.reg_read(A.UC_ARM64_REG_PC)==END
        if not a.reg_read(A.UC_ARM64_REG_X0):
            skipped+=1
            continue
        x.emu_start(addr,addr+len(body)-1,count=96)
        assert x.reg_read(X.UC_X86_REG_RIP)==addr+len(body)-1
        expected = tuple(x.reg_read(r) for r in regs)
        actual = struct.unpack('<16Q',a.mem_read(STATE,128))
        assert actual==expected,(n,mode)
        ok+=1
        seen.add(n)
print('equal:',ok,'outside memory:',skipped,'distinct checked:',len(seen),'of',len(raws))

