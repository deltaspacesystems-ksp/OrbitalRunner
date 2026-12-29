"""Translated CRT, SRW and spin-count imports against the host's own libraries.

On Windows the reference is ucrtbase, vcruntime140 and kernel32. Elsewhere it is
libc and libm, with UTF-16 units widened for wcs* and an explicit SRW state model.
The two references are reported separately. Set AOT_LD64 to ld64.lld.
"""
import ctypes as C,math,os,random,struct,subprocess
from collections import Counter
from pathlib import Path
import lief,unicorn as u
from unicorn import arm64_const as arm
from blocks import compile_body,CRT_EXTRA,SRW,HEADER
from module_aot import Unit,link

WINDOWS=os.name=='nt'
BASE,SIZE=0x10000,0x4000
STACK=BASE+SIZE-256
REC=struct.Struct('<5Q8s3Q')   # pc r1 r2 r8 tid | xmm0 | status rax r9
RUNNER="""
typedef struct {U pc,r1,r2,r8,tid;B x[8];U status,rax,r9;} Rec;
void *memset(void *p,int c,unsigned long n){volatile B *q=p;while(n--)*q++=(B)c;return p;}
void *memcpy(void *p,const void *s,unsigned long n){volatile B *q=p;const B *t=s;while(n--)*q++=*t++;return p;}
void bzero(void *p,unsigned long n){memset(p,0,n);}
static Guest g;
void batch(Rec *rec,W n,B *mem,Guest *g){
    ModuleCRT *crt=(ModuleCRT*)(g+1);
    memset(crt,0,sizeof *crt);
    crt->heap=%d;crt->heapSize=2048;crt->env=%d;
    for(;n--;rec++){
        memset(g,0,sizeof *g);
        g->base=%d;g->mem=mem;g->size=%d;g->budget=2000;g->tid=(W)rec->tid;
        g->r[1]=rec->r1;g->r[2]=rec->r2;g->r[8]=rec->r8;g->r[9]=rec->r9;g->crt=crt;g->r[4]=%d;/*setup*/
        memcpy(&g->v[0][0],rec->x,8);
        rec->status=run_module(g,rec->pc)&&g->r[4]==%d;
        memcpy(rec->x,&g->v[0][0],8);rec->rax=g->r[0];
    }
}
"""%(BASE+0x2000,BASE+0x2ff0,BASE,SIZE,STACK,STACK)
RUNNER=RUNNER.replace('static Guest g;\n','')

class Module:
    def __init__(self,services=None,tag='import-cases',setup=''):
        self.pc={}
        codes,iat={},{}
        if services is None:
            services=dict(CRT_EXTRA)
            services['kernel32.dll']=SRW+('SetCriticalSectionSpinCount',)
        for dll,names in services.items():
            for fn in names:
                pc=0x100000+16*len(codes)
                codes[pc]=bytes.fromhex('ff1502000000 c3')
                iat[pc+8]=dll+'!'+fn
                self.pc[dll,fn]=pc
        out=Path('.local')/tag
        out.mkdir(parents=True,exist_ok=True)
        units={pc:compile_body(raw,f'unit{pc}',pc,module=Unit(codes,iat)) for pc,raw in codes.items()}
        (out/'test.c').write_text(HEADER+'\n'.join(link(units))+RUNNER.replace('/*setup*/',setup))
        zig=Path('.tools')/'ziglang'/('zig.exe' if WINDOWS else 'zig')
        subprocess.run([str(zig),'cc','-target','aarch64-ios','-O1','-g0','-ffp-contract=off','-ffreestanding',
            '-fno-stack-protector','-fno-jump-tables','-w','-c',str(out/'test.c'),'-o',str(out/'test.o')],check=True)
        subprocess.run([os.environ.get('AOT_LD64','ld64.lld'),'-arch','arm64','-platform_version','ios',
            '17.0','17.0','-dylib',str(out/'test.o'),'-o',str(out/'test.dylib')],check=True)
        image=lief.parse(str(out/'test.dylib'))
        text=image.get_segment('__TEXT')
        assert not text.virtual_address and all(s.name in ('__TEXT','__LINKEDIT') for s in image.segments)
        self.cpu=cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
        self.start,self.data,self.stop=0x100000000,0x500000,0x900000
        cpu.mem_map(self.start,(text.virtual_size+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_write(self.start,bytes(text.content))
        cpu.mem_map(self.data,self.stop-self.data)
        self.entry=self.start+image.get_symbol('_batch').value

    def __call__(self,calls,memory):
        """calls: (dll, fn, r1, r2, r8, tid, xmm0 bytes[, r9]). Returns [(status, rax, xmm0)], memory."""
        cpu=self.cpu
        assert len(memory)==SIZE
        records=b''.join(REC.pack(self.pc[c[:2]],*c[2:6],c[6],0,0,c[7] if len(c)>7 else 0) for c in calls)
        assert len(records)<0x200000
        mem=self.data+0x200000
        cpu.mem_write(self.data,records)
        cpu.mem_write(mem,memory)
        for reg,value in ((arm.UC_ARM64_REG_X0,self.data),(arm.UC_ARM64_REG_X1,len(calls)),
                (arm.UC_ARM64_REG_X2,mem),(arm.UC_ARM64_REG_X3,mem+0x100000),
                (arm.UC_ARM64_REG_SP,self.stop-16),(arm.UC_ARM64_REG_LR,self.stop)):cpu.reg_write(reg,value)
        cpu.emu_start(self.entry,self.stop)
        assert cpu.reg_read(arm.UC_ARM64_REG_PC)==self.stop
        out=[REC.unpack_from(cpu.mem_read(self.data,len(records)),at) for at in range(0,len(records),REC.size)]
        return [(r[6],r[7],r[5]) for r in out],bytes(cpu.mem_read(mem,SIZE))

if WINDOWS:
    LIBS=[C.CDLL('ucrtbase'),C.CDLL('vcruntime140')]
    # Python selects the user's LC_CTYPE at startup. The translation models the C locale.
    LIBS[0].setlocale.argtypes,LIBS[0].setlocale.restype=(C.c_int,C.c_char_p),C.c_char_p
    assert LIBS[0].setlocale(0,b'C')==b'C'
else:
    LIBS=[C.CDLL('libc.so.6'),C.CDLL('libm.so.6')]
def host(name,result,*args):
    for lib in LIBS:
        fn=getattr(lib,name,None)
        if fn is not None:
            fn.argtypes,fn.restype=args,result
            return fn
    return None

P=C.c_void_p
UNIT=2 if WINDOWS else 4
PTR=('strchr','wcschr','wcsrchr','memchr')
TEXT={'strcmp':(P,P),'wcscmp':(P,P),'strncmp':(P,P,C.c_size_t),'wcsncmp':(P,P,C.c_size_t),
      'strchr':(P,C.c_int),'wcschr':(P,C.c_int),'wcsrchr':(P,C.c_int),'memchr':(P,C.c_int,C.c_size_t),
      'wcslen':(P,),'wcsncpy':(P,P,C.c_size_t),'_wtoi':(P,),'atoi':(P,)}
MATH=('truncf','trunc','floor','floorf','ceil','ceilf','fabs','fabsf','sqrt','sqrtf')

def sign(v):return (v>0)-(v<0)
def signed(v):return C.c_int32(v&0xffffffff).value

def text_checks(module,rng,done):
    a_at,b_at=0,0x1000
    for dll,names in CRT_EXTRA.items():
        for fn in names:
            if fn not in TEXT:continue
            wide='w' in fn[:2]
            native='wcstol' if fn=='_wtoi' and not WINDOWS else fn
            args=TEXT[fn]+((P,C.c_int) if native!=fn else ())
            ref=host(native,P if fn in PTR else C.c_size_t if fn=='wcslen' else C.c_int if fn!='wcsncpy' else P,*args)
            if ref is None:
                done['no reference '+fn]+=1
                continue
            unit=2 if wide else 1
            pack=lambda s,w:b''.join(c.to_bytes(w,'little') for c in s)
            for _ in range(160):
                alphabet=(1,65,66,127)+((0x100,0x141,0x8000,0xffff) if wide else (128,255))
                a=[rng.choice(alphabet) for _ in range(rng.randrange(12))]
                b=a[:rng.randrange(13)]+[rng.choice(alphabet) for _ in range(rng.randrange(3))] if rng.random()<.8 else a[:]
                refuse=False
                if fn in ('atoi','_wtoi'):
                    value=rng.choice((0,7,2147483647,2147483648,2147483649,99999999999,rng.randrange(1<<31)))
                    mark=rng.choice(('','-','+','--','+ '))
                    a=[ord(c) for c in rng.choice(('',' ','\t\r\n\v\f '))+mark+rng.choice(('','000'))+str(value)+rng.choice(('','x','.5',' 9'))]
                    if rng.random()<.1:a=[ord(c) for c in rng.choice(('','-','abc',' '))]
                    elif mark in ('','-','+'):refuse=value>2147483647+(mark=='-')
                count=rng.choice((0,1,2,5,12,20))
                char=rng.choice([0,*alphabet])|(0x7f0000 if rng.random()<.3 and WINDOWS else 0)
                a+=[0];b+=[0]
                memory=bytearray(rng.randbytes(SIZE))
                raw=[pack(a,unit),pack(b,unit)]
                for at,data in zip((a_at,b_at),raw):memory[at:at+len(data)]=data
                w=UNIT if wide else 1
                # memchr may legitimately inspect bytes following the terminator.
                tail=memory[len(raw[0]):len(raw[0])+64] if not wide else b''
                x=C.create_string_buffer(pack(a,w)+bytes(tail)+bytes(64))
                y=C.create_string_buffer(pack(b,w)+bytes(64))
                px,py=C.addressof(x),C.addressof(y)
                r2,r8=BASE+b_at,count
                if fn=='wcsncpy':
                    dest=C.create_string_buffer(b'\xee'*(20*w+w))
                    ref(C.addressof(dest),py,count)
                    memory[a_at:a_at+42]=b'\xee'*42
                    units=[int.from_bytes(dest.raw[w*k:w*k+w],'little')&0xffff for k in range(21)]
                    expected_memory=bytes(memory[:a_at])+pack(units,2)+bytes(memory[a_at+42:])
                    want=BASE+a_at
                else:
                    expected_memory=bytes(memory)
                    if fn in ('strcmp','wcscmp'):want=ref(px,py)
                    elif fn in ('strncmp','wcsncmp'):want=ref(px,py,count)
                    elif fn in PTR:
                        r2=char
                        want=ref(px,char,count) if fn=='memchr' else ref(px,char)
                        want=0 if want is None else BASE+a_at+(want-px)//w*unit
                    elif native!=fn:want=ref(px,None,10) if not refuse else 0
                    else:want=ref(px)
                got,after=module([(dll,fn,BASE+a_at,r2,r8,0,bytes(8))],bytes(memory))
                status,rax,_=got[0]
                info=(dll,fn,a,b,count,char,status,hex(rax),want)
                if refuse:assert not status,info
                else:
                    assert status==1,info
                    if fn in ('strcmp','strncmp','wcscmp','wcsncmp'):assert sign(signed(rax))==sign(want),info
                    elif fn in ('atoi','_wtoi'):assert signed(rax)==want,info
                    else:assert rax==want,info
                # The call pushes a return address below the guest stack pointer.
                assert after[:SIZE-512]==expected_memory[:SIZE-512],info
                done[fn]+=1
            # Text running off the end of guest memory must stop the module.
            if fn!='memchr' and fn!='wcsncpy':
                memory=b'\x01'*SIZE
                r2=5 if fn in PTR else BASE+0x2000
                if fn in ('atoi','_wtoi'):memory=b' '*SIZE if unit==1 else b' \0'*(SIZE//2)
                got,_=module([(dll,fn,BASE+SIZE-32,r2,64,0,bytes(8))],memory)
                assert not got[0][0],('range',fn)

def class_checks(module,done):
    dll='api-ms-win-crt-string-l1-1-0.dll'
    for fn,values in (('isspace',[-1,*range(256)]),('iswspace',range(128))):
        ref=host(fn,C.c_int,C.c_int if fn=='isspace' else C.c_uint)
        got,_=module([(dll,fn,v&0xffffffff,0,0,0,bytes(8)) for v in values],bytes(SIZE))
        for v,(status,rax,_) in zip(values,got):
            want=ref(v)
            assert status==1 and (signed(rax)==want if WINDOWS else bool(rax)==bool(want)),(fn,v,rax,want)
            done[fn]+=1

def math_checks(module,rng,done):
    dll='api-ms-win-crt-math-l1-1-0.dll'
    for fn in MATH+('_finite','_isnan'):
        single=fn.endswith('f')
        fmt,kind=('<f',C.c_float) if single else ('<d',C.c_double)
        n=struct.calcsize(fmt)
        top=1<<(8*n-1)
        inf=0x7f800000 if single else 0x7ff<<52
        bits=[0,1,inf-1,inf,inf+1,inf|(top>>9 if single else top>>12),top-1]
        for v in (.5,1.,1.5,2.,2.5,.49999997,8388607.5,4503599627370495.5,1e30):
            bits.append(int.from_bytes(struct.pack(fmt,v),'little'))
        bits+=[b|top for b in bits]+[rng.randrange(2*top) for _ in range(400)]
        for _ in range(400):bits.append(int.from_bytes(struct.pack(fmt,rng.uniform(-1e6,1e6)),'little'))
        got,_=module([(dll,fn,0,0,0,0,b.to_bytes(8,'little')) for b in bits],bytes(SIZE))
        ref=host(fn,C.c_int if fn[0]=='_' else kind,kind)
        if ref is None and fn=='fabsf':ref=lambda v:abs(v.value if hasattr(v,'value') else v);done['fabsf by definition']+=1
        for b,(status,rax,xmm) in zip(bits,got):
            v,=struct.unpack(fmt,b.to_bytes(n,'little'))
            if fn[0]=='_':
                want=math.isfinite(v) if fn=='_finite' else math.isnan(v)
                if ref is not None:assert bool(ref(v))==want,(fn,hex(b))
                assert status==1 and bool(rax)==want,(fn,hex(b),rax)
            elif not math.isfinite(v) or 'sqrt' in fn and v<0:
                assert not status,(fn,hex(b))
            else:
                assert status==1 and xmm[:n]==struct.pack(fmt,ref(v)),(fn,hex(b),xmm.hex(),ref(v))
            done[fn]+=1

def srw_checks(module,rng,done):
    """Legal random sequences over three guest threads, plus calls that would block."""
    init,shared,exclusive,try_shared,try_exclusive,end_shared,end_exclusive=SRW
    real=C.windll.kernel32 if WINDOWS else None
    if real:
        for fn in SRW:
            getattr(real,fn).argtypes=(P,)
            getattr(real,fn).restype=C.c_ubyte if fn.startswith('Try') else None
    for _ in range(60):
        lock=C.c_uint64(0)
        readers=Counter()
        owner=0
        calls=[('kernel32.dll',init,BASE,0,0,1,bytes(8))]
        expected=[(1,None)]
        for _ in range(60):
            tid=rng.randrange(1,4)
            options=[try_shared,try_exclusive,shared,exclusive]
            if readers[tid]:options+=[end_shared]*4
            if owner==tid:options+=[end_exclusive]*4
            if owner!=tid:options.append(end_exclusive)     # misuse, must be refused
            fn=rng.choice(options)
            busy=bool(owner) or (sum(readers.values())>0 if fn in (exclusive,try_exclusive) else False)
            result=None
            legal=True
            if fn in (try_shared,try_exclusive):result=int(not busy)
            elif fn in (shared,exclusive):legal=not busy
            elif fn==end_exclusive:legal=owner==tid
            if legal and real:
                value=getattr(real,fn)(C.byref(lock))
                if result is not None:assert value==result,(fn,value,result)
            if legal and result!=0:
                if fn in (shared,try_shared):readers[tid]+=1
                elif fn in (exclusive,try_exclusive):owner=tid
                elif fn==end_shared:readers[tid]-=1
                else:owner=0
            calls.append(('kernel32.dll',fn,BASE,0,0,tid,bytes(8)))
            expected.append((int(legal),result))
        got,memory=module(calls,b'\xff'*SIZE)
        for call,(status,rax,_),(legal,result) in zip(calls,got,expected):
            assert status==legal and (result is None or rax==result),(call,status,rax,legal,result)
            done['SRW']+=1
        assert (memory[:8]==bytes(8))==(not owner and not sum(readers.values()))
    for address in (BASE+4,BASE+SIZE-4):
        got,_=module([('kernel32.dll',fn,address,0,0,1,bytes(8)) for fn in SRW],bytes(SIZE))
        assert not any(r[0] for r in got)
    fn='SetCriticalSectionSpinCount'
    values=[0,1,4000,0xffffff]
    got,memory=module([('kernel32.dll',fn,BASE,v,0,1,bytes(8)) for v in values],bytes(SIZE))
    assert [(s,r) for s,r,_ in got]==list(zip([1]*4,[0]+values[:-1]))
    if real:
        section=C.create_string_buffer(40)
        real.InitializeCriticalSectionEx(section,0,0)
        real.SetCriticalSectionSpinCount(section,0)
        for v,(_,rax,_) in zip(values,got):assert real.SetCriticalSectionSpinCount(section,v)&0xffffffff==rax
        real.DeleteCriticalSection(section)
    done[fn]+=len(values)

if __name__=='__main__':
    rng=random.Random(86)
    module=Module()
    done=Counter()
    text_checks(module,rng,done)
    class_checks(module,done)
    math_checks(module,rng,done)
    srw_checks(module,rng,done)
    names={fn for group in CRT_EXTRA.values() for fn in group}|{'SRW','SetCriticalSectionSpinCount'}
    print('reference:','ucrtbase, vcruntime140, kernel32' if WINDOWS else 'libc, libm, SRW model',
          'checks',sum(done.values()),'not covered',sorted(names-done.keys()),dict(done))
