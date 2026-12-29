"""RtlVirtualUnwind and RtlLookupFunctionEntry against ntdll, on synthetic and real unwind data. Windows only.
Usage: unwind_cases.py        synthetic and hand-computed frames
       unwind_cases.py PE     every kind of position in a real file, only read
The native side works on private copies of the image and stack. Pointers into them
are rebased before comparing the whole CONTEXT. Set AOT_LD64 to ld64.lld."""
import ctypes as C,random,struct,sys
from collections import Counter
from pathlib import Path
import pefile,unicorn as u
from import_cases import Module,WINDOWS,BASE,SIZE,STACK

STACK_SIZE=0x100000
HOST_IMAGE,HOST_INFO,HOST_STACK=0x1000000000,0x2000000000,0x2000100000
# The record stack at STACK stays below the contexts, which stay below the data.
CTX,OUT,LOW=BASE+0x5000,BASE+0x6000,BASE+0x10000
# Batched records have one CONTEXT and output slot each, past the random data.
SLOTS,SLOT,BATCH=BASE+STACK_SIZE,0x500,256
ARENA=STACK_SIZE+SLOT*BATCH
SETUP=(f'const U *info=(const U*){HOST_INFO}ULL;g->image=(const B*){HOST_IMAGE}ULL;'
       f'g->imageBase=info[0];g->imageSize=info[1];g->mem=(B*){HOST_STACK}ULL;g->size={ARENA};'
       f'if(rec->tid){{U at={SLOTS-SLOT}+{SLOT}*rec->tid,args[4]={{at,at+1232,at+1240,0}};'
       f'memcpy(g->mem+{STACK-BASE+32},args,32);}}')
NAME,LOOKUP=(('kernel32.dll',fn) for fn in ('RtlVirtualUnwind','RtlLookupFunctionEntry'))
MASK=(1<<64)-1
NONVOLATILE=(3,5,6,7,12,13,14,15)
q=lambda data,at:int.from_bytes(data[at:at+8],'little')

class Pair:
    """One image mapped for both sides."""
    def __init__(self,module,image,base,table):
        self.cpu,self.module,self.base,self.size=module.cpu,module,base,len(image)
        self.pages=(len(image)+0xffff)&~0xffff
        self.cpu.mem_map(HOST_IMAGE,self.pages,u.UC_PROT_READ)
        self.cpu.mem_write(HOST_IMAGE,bytes(image))
        self.cpu.mem_write(HOST_INFO,struct.pack('<2Q',base,len(image)))
        self.native=kernel.VirtualAlloc(None,self.pages,0x3000,4)
        assert self.native
        C.memmove(self.native,bytes(image),len(image))
        at,size=table
        self.table=self.native+at
        # RtlVirtualUnwind looks up jump targets itself.
        assert ntdll.RtlAddFunctionTable(self.table,size//12,self.native)
    def close(self):
        assert ntdll.RtlDeleteFunctionTable(self.table)
        assert kernel.VirtualFree(self.native,0,0x8000)
        self.cpu.mem_unmap(HOST_IMAGE,self.pages)
    def normal(self,v):
        if native_stack<=v<native_stack+STACK_SIZE:return v-native_stack+BASE
        if self.native<=v<self.native+self.size:return v-self.native+self.base
        return v

    def lookup(self,pcs,label,done):
        got,_=self.module([(*LOOKUP,self.base+pc,SLOTS+8*k,0,0,bytes(8)) for k,pc in enumerate(pcs)],bytes(SIZE))
        out=struct.unpack(f'<{len(pcs)}Q',self.cpu.mem_read(HOST_STACK+STACK_SIZE,8*len(pcs)))
        for pc,(status,rax,_),base in zip(pcs,got,out):
            found=C.c_uint64()
            want=self.normal(ntdll.RtlLookupFunctionEntry(self.native+pc,C.byref(found),None) or 0)
            assert status and rax==want and base==self.base and (not want or found.value==self.native),(label,hex(pc),hex(rax),hex(want))
            done[label+(': lookup' if rax else ': lookup leaf')]+=1

    def run(self,cases,label,done):
        """cases: (kind, pc, entry, context), with guest addresses in the context."""
        for first in range(0,len(cases),BATCH):self.batch(cases[first:first+BATCH],label,done)
    def batch(self,cases,label,done):
        fill=b'\x77'*(SLOT-1232)
        self.cpu.mem_write(HOST_STACK+STACK_SIZE,b''.join(c[3]+fill for c in cases))
        got,_=self.module([(*NAME,kind,self.base,self.base+pc,k+1,bytes(8),self.base+entry)
                           for k,(kind,pc,entry,_) in enumerate(cases)],bytes(SIZE))
        results=bytes(self.cpu.mem_read(HOST_STACK+STACK_SIZE,SLOT*len(cases)))
        for k,((kind,pc,entry,before),(status,rax,_)) in enumerate(zip(cases,got)):
            after=results[SLOT*k:SLOT*k+SLOT]
            native=bytearray(before+fill)
            for r in range(16):
                v=q(native,120+8*r)
                if BASE<=v<BASE+STACK_SIZE:native[120+8*r:128+8*r]=(v-BASE+native_stack).to_bytes(8,'little')
            at=native_stack+STACK_SIZE
            C.memmove(at,bytes(native),SLOT)
            fault=None
            try:handler=self.normal(ntdll.RtlVirtualUnwind(kind,self.native,self.native+pc,self.native+entry,at,at+1232,at+1240,None) or 0)
            except OSError as error:fault=error
            info=(label,hex(pc),hex(entry),kind,status,fault)
            if fault:
                # ntdll also needs 16-byte alignment for saved XMM registers.
                done[label+': ntdll faults, '+('alignment only' if status else 'refused')]+=1
                assert not status or q(before,120+32)&15,info
                continue
            want=bytearray(C.string_at(at,SLOT))
            for f in [120+8*r for r in range(17)]+[1232,1240]:want[f:f+8]=self.normal(q(want,f)).to_bytes(8,'little')
            if not status:
                head=C.string_at(self.native+entry+8,4)
                assert C.string_at(self.native+int.from_bytes(head,'little'),1)[0]&7==2,info
                done[label+': version 2 refused']+=1
                continue
            diff=[(hex(f),hex(q(after,f)),hex(q(want,f))) for f in range(0,SLOT,8) if after[f:f+8]!=want[f:f+8]]
            assert rax==handler and not diff,(info,hex(rax),hex(handler),diff)
            done[label+': handler' if rax else label]+=1
        assert C.string_at(native_stack,STACK_SIZE)==stack_data,'ntdll changed the stack'

def context(rng):
    c=bytearray(rng.randbytes(1232))
    c[48:52]=(0x10000f).to_bytes(4,'little')
    for r in range(16):
        # Frame registers must reach the stack. Every other value is arbitrary.
        if r in NONVOLATILE or r==4 or rng.random()<.3:
            v=LOW+rng.randrange(0x20000,0xa0000)&~15
            if r==4 and rng.random()<.3:v+=8
            c[120+8*r:128+8*r]=v.to_bytes(8,'little')
    return bytes(c)

EPILOGUES=[bytes.fromhex(s) for s in ('c3','c20800','f3c3','ff2500000000','48ff2500000000','48ffe0','49ffe3','ffe0','90','cc',
    'e800000000','488b01','48ffc0','48ff27','f2c3')]
def synthetic(rng):
    """Random functions with version 1 codes, handlers, chains, frames and epilogues."""
    image=bytearray(rng.randbytes(0x40000))
    count=400
    table=0x1000
    unwind=0x4000
    entries=[]
    for k in range(count):
        begin=0x10000+k*0x100
        end=begin+rng.choice((0x100,0xf0,0x80))
        prolog=rng.randrange(4,60)
        frame=rng.choice((0,0,3,5,13,14))
        offset=rng.randrange(16) if frame else 0
        chain=k and rng.random()<.25
        codes=[]
        ops=[rng.choice((0,0,0,1,2,2,4,4,5,8,9)) for _ in range(rng.randrange(7))]
        if frame and not chain or rng.random()<.02:ops.insert(rng.randrange(len(ops)+1),3)
        if rng.random()<.08:ops.append(10)
        at=prolog
        for op in ops:
            at=max(0,at-rng.randrange(8))
            arg=rng.choice(NONVOLATILE) if op in (0,4,5) else rng.randrange(6,16) if op in (8,9) else rng.randrange(16) if op==2 else rng.randrange(2) if op in (1,10) else 0
            raw=bytes((at,op|arg<<4))
            if op==1:raw+=(rng.randrange(17,2000).to_bytes(2,'little') if not arg else (8*rng.randrange(2000)).to_bytes(4,'little'))
            elif op in (4,8):raw+=rng.randrange(300).to_bytes(2,'little')
            elif op in (5,9):raw+=(16*rng.randrange(300)).to_bytes(4,'little')
            codes.append(raw)
        body=b''.join(codes)
        n=len(body)//2
        flags=4 if chain else rng.choice((0,0,1,2,3))
        info=bytes((1|flags<<3,prolog,n,frame|offset<<4))+body+bytes(2*(n&1))
        info+=struct.pack('<3I',*rng.choice(entries)) if chain else rng.randrange(0x10000,0x20000).to_bytes(4,'little')+rng.randbytes(8)
        image[unwind:unwind+len(info)]=info
        entries.append((begin,end,unwind))
        # Epilogue candidates fill the part after the prologue.
        pos=begin+64
        while pos<end-40:
            code=b''
            form=rng.randrange(5)
            if form==1:code=b'\x48\x83\xc4'+(8*rng.randrange(16)).to_bytes(1,'little')
            elif form==2:code=b'\x48\x81\xc4'+(8*rng.randrange(1000)).to_bytes(4,'little')
            elif form>2:
                reg=frame or 5
                small=form==3
                code=bytes((0x48|reg>>3,0x8d,(0x60 if small else 0xa0)|reg&7))+rng.randrange(-128,128).to_bytes(4,'little',signed=True)[:1 if small else 4]
            for _ in range(rng.randrange(4)):
                reg=rng.choice(NONVOLATILE)
                code+=(b'\x41' if reg>7 else b'\x40' if rng.random()<.2 else b'')+bytes((0x58|reg&7,))
            if rng.random()<.4:
                here=pos+len(code)
                target=rng.choice((begin,begin+8,end-1,end,rng.choice(entries)[0],rng.choice(entries)[0]+4,entries[entries.index(entries[-1])][0]-4,0x800,0x3f000))
                if chain:target=rng.choice((target,)+tuple(struct.unpack('<3I',info[-12:])[:1])*2+(struct.unpack('<3I',info[-12:])[0]+5,))
                near=target-here-2
                code+=b'\xeb'+near.to_bytes(1,'little',signed=True) if -128<=near<128 else b'\xe9'+(target-here-5).to_bytes(4,'little',signed=True)
            else:code+=rng.choice(EPILOGUES)
            code=code[:end-pos]
            image[pos:pos+len(code)]=code
            starts.setdefault(k,[]).append(pos)
            pos+=len(code)
        unwind+=len(info)+3&~3
    assert unwind<0x10000
    header=0x80
    image[0:64]=bytes(60)+header.to_bytes(4,'little')
    image[header:header+4]=b'PE\0\0'
    image[header+24:header+26]=b'\x0b\x02'
    image[header+160:header+168]=struct.pack('<2I',table,12*count)
    image[table:table+12*count]=b''.join(struct.pack('<3I',*e) for e in entries)
    return image,(table,12*count),entries

def explicit(pair,image,done):
    """Hand-computed frames, so ntdll is not the only reference, and refusals."""
    write=lambda at,data:pair.cpu.mem_write(HOST_IMAGE+at,data)
    info,entry=0x3e000,0x3e100
    write(entry,struct.pack('<3I',0x3d000,0x3d080,info))
    write(0x3d000,b'\x90'*0x80)
    # push rbx; sub rsp,20h; handler at 0x1234.
    write(info,bytes.fromhex('0905020005320130')+struct.pack('<I',0x1234))
    rsp=LOW+0x30000
    word=lambda at:q(stack_data,at-BASE)
    def call(pc,kind=1,at=entry,base=None,args=None,ctx=CTX,frame=0):
        c=bytearray(context(random.Random(1)));c[120+32:128+32]=rsp.to_bytes(8,'little')
        if frame:c[120+8*5:128+8*5]=frame.to_bytes(8,'little')
        pair.cpu.mem_write(HOST_STACK+CTX-BASE,bytes(c)+bytes(OUT+16-CTX-1232))
        pair.cpu.mem_write(HOST_STACK+STACK-BASE+32,args or struct.pack('<4Q',ctx,OUT,OUT+8,0))
        got,_=pair.module([(*NAME,kind,pair.base if base is None else base,pair.base+pc,0,bytes(8),pair.base+at)],bytes(SIZE))
        x=bytes(pair.cpu.mem_read(HOST_STACK+CTX-BASE,OUT+16-CTX))
        return got[0][:2],q(x,120+24),q(x,120+32),q(x,248),q(x,OUT-CTX),q(x,OUT-CTX+8)
    before=q(context(random.Random(1)),120+24)
    b=pair.base
    assert call(0x3d010)==((1,b+0x1234),word(rsp+32),rsp+48,word(rsp+40),b+info+12,rsp)
    assert call(0x3d010,2)==((1,0),word(rsp+32),rsp+48,word(rsp+40),0,rsp)
    assert call(0x3d001)==((1,0),word(rsp),rsp+16,word(rsp+8),0,rsp)
    assert call(0x3d000)==((1,0),before,rsp+8,word(rsp),0,rsp)
    write(0x3d040,bytes.fromhex('5bc3'))
    assert call(0x3d040)==((1,0),word(rsp),rsp+16,word(rsp+8),0,rsp)
    assert call(0x3d041)==((1,0),before,rsp+8,word(rsp),0,rsp)
    done['explicit']+=6
    good=struct.pack('<4Q',CTX,OUT,OUT+8,0)
    bad=[dict(base=pair.base+1),dict(at=pair.size),dict(at=entry+2),dict(pc=pair.size),dict(ctx=CTX+8),
         dict(args=struct.pack('<4Q',CTX,0,OUT+8,0)),dict(args=struct.pack('<4Q',CTX,OUT,0,0)),
         dict(args=struct.pack('<4Q',CTX,OUT,OUT+8,OUT+64)),dict(args=struct.pack('<4Q',BASE+ARENA-1024,OUT,OUT+8,0))]
    for case in bad:
        case={'pc':0x3d010,**case}
        assert not call(**case)[0][0],case
    # Version 2, unknown codes, truncated codes and an endless chain.
    for raw in ('0a05020005320130','0105010005060000','0105010005070000','01050100050b0000','0105010005240000',
                '0105010005010000','0105010001000000'):
        write(info,bytes.fromhex(raw)+bytes(8))
        ok=raw=='0105010001000000'
        assert bool(call(0x3d010)[0][0])==ok,raw
    write(info,bytes.fromhex('21000000')+struct.pack('<3I',0x3d000,0x3d080,info))
    assert not call(0x3d010)[0][0]
    # A stack slot outside guest memory.
    write(info,bytes.fromhex('0105030005110000 0010 0000'.replace(' ','')))
    assert not call(0x3d010)[0][0]
    done['explicit refusals']+=len(bad)+8

def real(module,path,rng,count,done):
    pe=pefile.PE(str(path),fast_load=True)
    image=pe.get_memory_mapped_image()
    d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    entries=list(struct.iter_unpack('<3I',image[d.VirtualAddress:d.VirtualAddress+d.Size]))
    pair=Pair(module,image,pe.OPTIONAL_HEADER.ImageBase,(d.VirtualAddress,d.Size))
    cases=[]
    try:
        for _ in range(count):
            k=rng.randrange(len(entries))
            begin,end,info=entries[k]
            if info&1 or info+4>len(image):continue
            prolog=image[info+1]
            pc=begin+rng.choice((0,rng.randrange(prolog+1),rng.randrange(end-begin),max(0,end-begin-rng.randrange(1,16))))
            # Often start on a return instruction and walk back into its epilogue.
            if rng.random()<.4:
                at=image.find(b'\xc3',begin,end)
                if at>=0:pc=max(begin,at-rng.randrange(12))
            cases.append((rng.randrange(4),min(pc,end-1),d.VirtualAddress+12*k,context(rng)))
        pair.run(cases,path.name,done)
        pair.lookup([rng.randrange(entries[-1][1]+64) for _ in range(1000)]+[x for e in entries[:300]+entries[-300:] for x in (e[0],e[1]-1,e[1])],path.name,done)
    finally:pair.close()

if __name__=='__main__':
    if not WINDOWS:sys.exit('ntdll is the reference, run this on Windows')
    P=C.c_void_p
    ntdll,kernel=C.WinDLL('ntdll'),C.WinDLL('kernel32')
    ntdll.RtlVirtualUnwind.argtypes,ntdll.RtlVirtualUnwind.restype=(C.c_uint32,P,P,P,P,P,P,P),P
    ntdll.RtlLookupFunctionEntry.argtypes,ntdll.RtlLookupFunctionEntry.restype=(P,P,P),P
    ntdll.RtlAddFunctionTable.argtypes,ntdll.RtlAddFunctionTable.restype=(P,C.c_uint32,P),C.c_ubyte
    ntdll.RtlDeleteFunctionTable.argtypes,ntdll.RtlDeleteFunctionTable.restype=(P,),C.c_ubyte
    kernel.VirtualAlloc.argtypes,kernel.VirtualAlloc.restype=(P,C.c_size_t,C.c_uint32,C.c_uint32),P
    kernel.VirtualFree.argtypes=(P,C.c_size_t,C.c_uint32)
    rng=random.Random(88)
    path=Path(sys.argv[1]) if len(sys.argv)>1 else None
    module=Module({NAME[0]:(NAME[1],LOOKUP[1])},'unwind-'+(path.stem if path else 'cases'),SETUP)
    native_stack=kernel.VirtualAlloc(None,ARENA+0x1000,0x3000,4)
    C.memmove(native_stack,stack_data:=rng.randbytes(STACK_SIZE),STACK_SIZE)
    module.cpu.mem_map(HOST_INFO,0x1000)
    module.cpu.mem_map(HOST_STACK,ARENA)
    module.cpu.mem_write(HOST_STACK,stack_data)
    done=Counter()
    if path:real(module,path,rng,5000,done)
    else:
        for _ in range(4):
            starts={}
            image,table,entries=synthetic(rng)
            pair=Pair(module,image,0x140000000,table)
            cases=[]
            for _ in range(5000):
                k=rng.randrange(len(entries))
                begin,end,_=entries[k]
                pc=rng.choice((begin+rng.randrange(64),rng.choice(starts[k]),rng.choice(starts[k])))
                cases.append((rng.randrange(4),pc,table[0]+12*k,context(rng)))
            pair.run(cases,'synthetic',done)
            pair.lookup([x for e in entries for x in (e[0]-1,e[0],e[1]-1,e[1])],'synthetic',done)
            explicit(pair,image,done)
            pair.close()
    print('reference: ntdll',dict(done))
