"""Second group of imports against ucrtbase and kernel32 on Windows, otherwise
against libc and explicit expectations. Set AOT_LD64 to ld64.lld."""
import ctypes as C,itertools,math,random,struct
from collections import Counter
from blocks import DIRECT,FORMAT,MUTEX,STRTO
from import_cases import Module,WINDOWS,BASE,SIZE,STACK,LIBS,UNIT,P,host

Z=bytes(8)
CRT='api-ms-win-crt-'
STRING,CONVERT,STDIO,HEAP=(CRT+x+'-l1-1-0.dll' for x in ('string','convert','stdio','heap'))
SERVICES={dll:tuple(names) for dll,names in DIRECT.items()}
# These need the loader or runtime and are checked in runtime_checks.c, unwinding in unwind_cases.py.
HOSTED=('TerminateProcess','RtlLookupFunctionEntry','RtlVirtualUnwind','GetCommandLineW','GetACP','GetUserDefaultLocaleName',
        'GetLocaleInfoEx','GetUserPreferredUILanguages')
SERVICES['kernel32.dll']=tuple(fn for fn in SERVICES['kernel32.dll'] if fn not in HOSTED)+('RtlCaptureContext',)
SERVICES['msvcp140.dll']=tuple(MUTEX)
SERVICES[STDIO]=tuple(FORMAT)

def wide(s):return b''.join(ord(c).to_bytes(2,'little') for c in s)+b'\0\0'
def host_text(s,w):return C.create_string_buffer(b''.join(ord(c).to_bytes(w,'little') for c in s)+bytes(w))
def place(mem,at,data):mem[at:at+len(data)]=data

def integers(module,rng,done):
    alphabet='0123456789abcdefghijklmnopqrstuvwxyzABCDEFXYZ'
    for fn in STRTO:
        is_wide='w' in fn[:2]
        bits=64 if '64' in fn else 32
        signed='u' not in fn[4:]
        native=host(fn,C.c_uint64 if bits==64 else C.c_uint32,P,*(() if fn=='_wtoi64' else (P,C.c_int))) if WINDOWS else None
        for _ in range(700):
            base=10 if fn=='_wtoi64' else rng.choice((0,0,2,8,10,10,16,16,36))
            edge=rng.choice((0,1,(1<<(bits-1))-1,1<<(bits-1),(1<<(bits-1))+1,(1<<bits)-1,1<<bits,rng.randrange(1<<bits),rng.randrange(1<<16)))
            b=base or rng.choice((8,10,16))
            body='';v=edge
            while v or not body:body=alphabet[v%b]+body;v//=b
            if b==16 and base in (0,16) and (base==0 or rng.random()<.5):body=rng.choice(('0x','0X'))+body
            if b==8 and base==0:body='0'+body
            mark=rng.choice(('','','-','+'))
            text=rng.choice(('',' ','\t\n '))+mark+body+rng.choice(('','.',' 7','!'))
            magnitude=edge
            if rng.random()<.08:
                text=rng.choice(('','-',' +','!5','  '));magnitude=None
            limit=((1<<(bits-1))-1+(mark=='-')) if signed else (1<<bits)-1
            fits=magnitude is None or magnitude<=limit
            end=len(text) if magnitude is None else text.index(body)+len(body)
            value=0 if magnitude is None else (-magnitude if mark=='-' else magnitude)&((1<<bits)-1)
            if magnitude is None:end=0
            mem=bytearray(b'\xaa'*SIZE)
            place(mem,0,wide(text) if is_wide else text.encode()+b'\0')
            unit=2 if is_wide else 1
            use_end=rng.random()<.7 and fn!='_wtoi64'
            got,after=module([(CONVERT,fn,BASE,BASE+0x800 if use_end else 0,base,0,Z)],bytes(mem))
            info=(fn,text,base,got,value,end)
            if native:
                x=host_text(text,unit)
                stop=C.c_void_p()
                at=C.addressof(x)
                real=native(at) if fn=='_wtoi64' else native(at,C.byref(stop),base)
                if fits:assert real==value and (fn=='_wtoi64' or (stop.value-at)//unit==end),(info,real,stop.value-at)
            elif fits:
                ref=host('strtoll' if signed else 'strtoull',C.c_uint64,P,P,C.c_int)
                x=host_text(text,1);stop=C.c_void_p();at=C.addressof(x)
                assert ref(at,C.byref(stop),base)&((1<<bits)-1)==value and stop.value-at==end,info
            assert got[0][0]==fits,info
            if fits:
                assert got[0][1]==value,info
                if use_end:assert int.from_bytes(after[0x800:0x808],'little')==BASE+end*unit,info
            done[fn]+=1
        if fn!='_wtoi64':
            for text,base in (('0x',16),('0xg',0),('5',1),('5',37)):
                mem=(wide(text) if is_wide else text.encode()+b'\0').ljust(SIZE,b'\0')
                assert not module([(CONVERT,fn,BASE,0,base,0,Z)],mem)[0][0][0],(fn,text,base)

def strings(module,rng,done):
    for fn in ('strstr','wcsstr'):
        unit=2 if fn[0]=='w' else 1
        w=UNIT if unit==2 else 1
        ref=host(fn,P,P,P)
        for _ in range(400):
            a=''.join(rng.choice('ab\xff') for _ in range(rng.randrange(14)))
            b=''.join(rng.choice('ab\xff') for _ in range(rng.randrange(5)))
            mem=bytearray(SIZE)
            for at,s in ((0,a),(0x800,b)):place(mem,at,b''.join(ord(c).to_bytes(unit,'little') for c in s))
            x,y=host_text(a,w),host_text(b,w)
            want=ref(C.addressof(x),C.addressof(y))
            want=0 if want is None else BASE+(want-C.addressof(x))//w*unit
            got=module([('vcruntime140.dll',fn,BASE,BASE+0x800,0,0,Z)],bytes(mem))[0][0]
            assert got[:2]==(1,want),(fn,a,b,got,want)
            done[fn]+=1
        assert not module([('vcruntime140.dll',fn,BASE,BASE+SIZE-32,0,0,Z)],b'\x01'*SIZE)[0][0][0]
    text='za\u017c\xf3\u0142\uffff'
    mem=bytearray(b'\xaa'*SIZE);place(mem,0x800,wide(text))
    got,after=module([(STRING,'wcscpy',BASE,BASE+0x800,0,0,Z)],bytes(mem))
    assert got[0][:2]==(1,BASE) and after[:len(wide(text))+1]==wide(text)+b'\xaa'
    done['wcscpy']+=1
    for fn in ('iswalpha','iswalnum','iswdigit'):
        ref=host(fn,C.c_int,C.c_uint)
        got,_=module([(STRING,fn,v,0,0,0,Z) for v in range(128)],bytes(SIZE))
        for v,(status,rax,_) in enumerate(got):
            want=ref(v)
            assert status==1 and (rax==want if WINDOWS else bool(rax)==bool(want)),(fn,v,rax,want)
            done[fn]+=1
        assert not module([(STRING,fn,0x105,0,0,0,Z)],bytes(SIZE))[0][0][0]

def modf(module,rng,done):
    values=[0.,-0.,.5,-1.5,2.,-2.,2**52+.5,1e300,5e-324]+[rng.uniform(-1e6,1e6) for _ in range(300)]
    ref=host('modf',C.c_double,C.c_double,P)
    for v in values:
        whole=C.c_double()
        part=ref(v,C.byref(whole))
        got,after=module([(CRT+'math-l1-1-0.dll','modf',0,BASE,0,0,struct.pack('<d',v))],bytes(SIZE))
        assert got[0][0]==1 and got[0][2]==struct.pack('<d',part) and after[:8]==bytes(whole),v
        done['modf']+=1
    assert not module([(CRT+'math-l1-1-0.dll','modf',0,BASE,0,0,struct.pack('<d',math.inf))],bytes(SIZE))[0][0][0]

def formats(module,rng,done):
    """Each case is one conversion between two literal characters."""
    real=None
    if WINDOWS:
        real={fn:getattr(LIBS[0],fn) for fn in FORMAT}
        for f in real.values():
            f.argtypes=(C.c_uint64,P,C.c_size_t,P,P,P);f.restype=C.c_int
    libc=host('snprintf',C.c_int) if not WINDOWS else None
    truncated=Counter()
    text='Astroneer'
    for fn,unit in FORMAT.items():
        for _ in range(2500):
            options=rng.choice((0,1,2,4,5,6))
            conv=rng.choice('dduixXocsSCp')
            flags=''.join(f for f in '-+ #0' if rng.random()<.2)
            width=rng.choice(('','','5','12','*'))
            precision=rng.choice(('','','.0','.3','.12','.*'))
            length=''
            args=[]
            if conv=='p':flags=flags.replace('#','').replace('0','').replace('+','').replace(' ','');precision=''
            if conv in 'csSC':
                length=rng.choice(('','','h','l','w'))
                flags=flags.replace('0','').replace('#','').replace('+','').replace(' ','')
                if conv in 'cC':precision=''
            elif conv!='p':length=rng.choice(('','','hh','h','l','ll','I64','I32','z','I'))
            star=[]
            if width=='*':star.append(rng.choice((-7,0,9)))
            if precision=='.*':star.append(rng.choice((-1,0,4)))
            value=rng.choice((0,1,-1,127,128,-129,65535,1<<31,(1<<63)-1,-(1<<63),rng.randrange(-1<<63,1<<63)))
            spec='%'+flags+width+precision+length+conv
            format_string='<'+spec+'>%%'
            is_wide=None
            if conv in 'csSC':
                natural=unit==2 and bool(options&4)
                is_wide=length in 'lw' if length in ('l','w') else False if length=='h' else natural if conv in 'cs' else not natural
            null=conv in 'sS' and rng.random()<.1
            if conv in 'cC':value=rng.choice((65,122,32))
            # Expected text, computed without the translation.
            w,left,prec=0,'-' in flags,None
            stars=list(star)
            if width=='*':
                w=stars.pop(0)
                if w<0:left,w=True,-w
            elif width:w=int(width)
            if precision=='.*':
                prec=stars.pop(0)
                if prec<0:prec=None
            elif precision:prec=int(precision[1:])
            if conv in 'sS':body=('(null)' if null else text)[:prec]
            elif conv in 'cC':body=chr(value)
            elif conv=='p':body='%016X'%(value&(1<<64)-1)
            else:body=None
            if body is not None:body=body.ljust(w) if left else body.rjust(w)
            elif not WINDOWS:
                cast={'hh':'hh','h':'h','':'','l':'','I32':''}.get(length,'ll')
                out=C.create_string_buffer(256)
                size=libc(out,C.c_size_t(256),('%'+flags+width+precision+cast+conv).encode(),*[C.c_int(v) for v in star],C.c_longlong(value))
                body=out.value.decode();assert size==len(body)
            want=None if body is None else '<'+body+'>%'
            count=rng.choice((64,64,64,8,1,0)) if rng.random()<.5 else 64
            measure=rng.random()<.1
            if measure:count=0
            encode=wide if unit==2 else lambda s:s.encode()+b'\0'
            mem=bytearray(b'\xaa'*SIZE)
            place(mem,0x800,encode(format_string))
            place(mem,0x900,wide(text) if is_wide else text.encode()+b'\0')
            pointer=conv in 'sS'
            slots=star+[(0 if null else BASE+0x900) if pointer else value]
            place(mem,0xa00,b''.join((v&(1<<64)-1).to_bytes(8,'little') for v in slots))
            place(mem,STACK-BASE+32,Z+(BASE+0xa00).to_bytes(8,'little'))
            got,after=module([(STDIO,fn,options,0 if measure else BASE,count,0,Z,BASE+0x800)],bytes(mem))
            status,rax,_=got[0]
            info=(fn,options,format_string,slots,count,measure,status,C.c_int32(rax&0xffffffff).value,after[:140],want)
            if real:
                buffer=C.create_string_buffer(b'\xaa'*256,256)
                content=C.create_string_buffer(bytes(mem[0x900:0x940]))
                template=C.create_string_buffer(encode(format_string))
                native=(C.c_uint64*4)(*[v&(1<<64)-1 for v in star+[(0 if null else C.addressof(content)) if pointer else value]])
                result=real[fn](options,None if measure else C.addressof(buffer),count,C.addressof(template),None,C.addressof(native))
                if want is not None and (measure or count==64):assert result==len(want),('model',info,result)
                if status:
                    assert C.c_int32(rax&0xffffffff).value==result and (measure or after[:256]==buffer.raw),(info,result,buffer.raw[:140])
                else:truncated[fn,options&3,count,result]+=1
                assert status or not measure and not options&2,(info,result)
            else:
                fits=measure or len(want)<count
                assert status==int(fits or bool(options&2) and not options&1),info
                if status:
                    assert rax==len(want),info
                    if not measure and count:
                        shown=encode(want[:count-1])
                        assert after[:len(shown)]==shown and after[count*unit:256]==b'\xaa'*(256-count*unit),info
            done[fn]+=1
        for bad in ('%f','%n','%q','%','%5000d'):
            mem=bytearray(SIZE);place(mem,0x800,wide(bad) if unit==2 else bad.encode())
            place(mem,STACK-BASE+32,Z+(BASE+0xa00).to_bytes(8,'little'))
            assert not module([(STDIO,fn,0,BASE,64,0,Z,BASE+0x800)],bytes(mem))[0][0][0],bad
    if truncated:print('refused truncations (function, mode, count, UCRT result):',dict(truncated))

def state(module,done):
    """Realloc, environment, mutex, context and termination."""
    heap,mem=BASE+0x2000,bytearray(b'\x5a'*SIZE)
    place(mem,0x2ff0,Z);place(mem,0,b'PATH\0')
    calls=[(HEAP,'realloc',0,32,0,0,Z),(HEAP,'realloc',0,32,0,0,Z),(HEAP,'realloc',heap,100,0,0,Z),
           (HEAP,'realloc',heap+64,20,0,0,Z),(HEAP,'realloc',heap+64,4096,0,0,Z),(HEAP,'realloc',heap+32,0,0,0,Z),
           (HEAP,'realloc',heap+8,64,0,0,Z),(HEAP,'realloc',heap+64,101,0,0,Z)]
    got,after=module(calls,bytes(mem))
    assert [g[:2] for g in got]==[(1,heap),(1,heap+32),(1,heap+64),(1,heap+64),(1,0),(1,0),(0,0),(1,heap+64)],got
    done['realloc']+=len(calls)
    data=bytearray(mem);place(data,0x2000,bytes(range(32)))
    got,after=module(calls[:3],bytes(data))
    assert after[0x2040:0x2060]==bytes(range(32))
    assert module([(CRT+'environment-l1-1-0.dll','getenv',BASE,0,0,0,Z)],bytes(mem))[0][0][:2]==(1,0)
    done['getenv']+=1
    k='kernel32.dll'
    got,_=module([(k,'GetCurrentProcess',0,0,0,0,Z),(k,'OutputDebugStringW',BASE+0x2ff0,0,0,0,Z),
                  (k,'OutputDebugStringW',BASE+SIZE-32,0,0,0,Z)],b'\1'*0x2ff0+Z+b'\1'*(SIZE-0x2ff8))
    assert got[0][:2]==(1,(1<<64)-1) and got[1][0]==1 and got[2][0]==0
    if WINDOWS:
        f=C.windll.kernel32.GetCurrentProcess;f.restype=C.c_uint64;assert f()==got[0][1]
    done['GetCurrentProcess']+=1;done['OutputDebugStringW']+=2
    init,lock,unlock,destroy=MUTEX
    m='msvcp140.dll'
    steps=[(init,1,1),(lock,1,1),(lock,1,1),(unlock,2,0),(lock,2,0),(unlock,1,1),(lock,2,0),(unlock,1,1),
           (lock,2,1),(destroy,1,0),(unlock,2,1),(destroy,1,1)]
    got,after=module([(m,fn,BASE,1,0,tid,Z) for fn,tid,_ in steps],bytes(mem))
    for (fn,tid,ok),(status,rax,_) in zip(steps,got):
        assert status==ok and (not ok or fn in (init,destroy) or not rax),(fn,tid,status,rax)
        done[fn]+=1
    assert after[80:96]==bytes(mem[80:96])
    got,after=module([(k,'RtlCaptureContext',BASE+0x100,0x22,0x88,0,b'12345678',0x99)],bytes(mem))
    q=lambda at:int.from_bytes(after[0x100+at:0x108+at],'little')
    pc=module.pc[k,'RtlCaptureContext']
    assert got[0][0]==1 and (q(128),q(136),q(152),q(184),q(192))==(BASE+0x100,0x22,STACK,0x88,0x99) and q(248)==pc+6
    assert q(416)==int.from_bytes(b'12345678','little') and q(48)&0xffffffff==0x10000f and after[0x100+1232]==0x5a
    assert not module([(k,'RtlCaptureContext',BASE+8,0,0,0,Z)],bytes(mem))[0][0][0]
    done['RtlCaptureContext']+=2
    for fn in ('abort','_invoke_watson','_invalid_parameter_noinfo_noreturn'):
        assert not module([(CRT+'runtime-l1-1-0.dll',fn,0,0,0,0,Z)],bytes(SIZE))[0][0][0]
        done[fn]+=1

if __name__=='__main__':
    rng=random.Random(87)
    module=Module(SERVICES,'import-more-cases')
    done=Counter()
    for check in (integers,strings,modf,formats):check(module,rng,done)
    state(module,done)
    names={fn for group in SERVICES.values() for fn in group}
    print('reference:','ucrtbase, kernel32' if WINDOWS else 'libc and explicit expectations',
          'checks',sum(done.values()),'not covered',sorted(names-done.keys()))
