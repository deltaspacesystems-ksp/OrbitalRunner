"""Link separately lowered units by guest VA. Only generated functions are callable."""
from blocks import compile_body, Unsupported, HEADER

class Unit:
    def __init__(self,roots,iat=()):
        self.roots=roots
        self.iat=iat
        self.direct=set()
        self.indirect=set()
        self.imports=set()

    def emit(self,name,entry,blocks,returns):
        lines=[f'static __attribute__((noinline)) int {name}(Guest *g,Flight *f,U resume){{',
               'U *r=g->r;',f'if(!resume)goto L{entry};']
        lines.extend(f'if(resume=={pc}ULL)goto L{pc};' for pc in sorted(returns))
        lines.append('return 0;')
        for pc,ops in blocks.items():
            lines.extend([f'L{pc}: {{if(!g->budget)return 0;g->budget--;',*ops,'}'])
        return '\n'.join(lines+['}','']).replace('no_of','f->no_of').replace('no_zs','f->no_zs')

PRELUDE="""
typedef struct {U next,resume; W no_of,no_zs;} Flight;
typedef struct {U caller,pc;} Continuation;
"""
# Status 0 rejects, 1 returns, 2 calls and 3 tail-jumps. No host recursion.
LOOP="""
    Flight f={0};
    Continuation stack[256];
    U depth=0,resume=0;
    for(;;){
        int status=step_unit(g,&f,entry,resume);
        if(status==0)return 0;
        if(status==1){
            if(!depth)return 1;
            Continuation c=stack[--depth];
            if(!valid(g,g->r[4],8)||read_le(g,g->r[4],8)!=c.pc)return 0;
            g->r[4]+=8;
            entry=c.caller;
            resume=c.pc;
            continue;
        }
        if(!compiled(f.next))return 0;
        if(status==2){
            if(depth==256||!valid(g,g->r[4]-8,8))return 0;
            stack[depth++]=(Continuation){entry,f.resume};
            g->r[4]-=8;
            write_le(g,g->r[4],f.resume,8);
        }
        resume=0;
        entry=f.next;
    }
}
"""

def link(units):
    yield PRELUDE
    yield from units.values()
    yield 'static int compiled(U entry){switch(entry){'
    for pc in sorted(units):yield f'case {pc}ULL:return 1;'
    yield 'default:return 0;}}'
    yield 'static int step_unit(Guest *g,Flight *f,U entry,U resume){switch(entry){'
    for pc in sorted(units):yield f'case {pc}ULL:return unit{pc}(g,f,resume);'
    yield 'default:return 0;}}'
    yield 'static int run_module(Guest *g,U entry){'
    yield LOOP

def fixture():
    # Nested register call -> virtual call -> direct call -> tail jump.
    codes={0x1000:'ffd1 83c001 c3',0x2000:'ff5208 01c0 c3',
           0x3000:'e8fb0f0000 c3',0x4000:'41ffe0',0x5000:'b815000000 c3',
           0x6000:'ff15fa0f0000 c3',0x8000:'48c7042400100000 c3',
           0x9000:'ffd1 c3',0xa000:'48d1e0 c3',0xb000:'48c1e002 ffd1 7001 c3 c3',
           0xc000:'c3',0xd000:'488d044d08000000 c3',
           0xe000:'48f7e2 c3',0xe100:'ffd1 7401 c3 c3',
           0xe200:'486bc002 4819d2 4883d000 c3'}
    imports={}
    for n,fn in enumerate(('GetSystemTimeAsFileTime','QueryPerformanceCounter',
                           'QueryPerformanceFrequency','GetCurrentProcessId','GetCurrentThreadId',
                           'TlsAlloc','TlsSetValue','TlsGetValue','TlsFree','InitializeSListHead',
                           'SetLastError','GetLastError','memcpy')):
        pc=0xf000+16*n
        imports[pc+8]=('vcruntime140.dll!' if fn=='memcpy' else 'kernel32.dll!')+fn
        codes[pc]='ff2502000000' if n%2 else 'ff1502000000 c3'
    units={pc:compile_body(bytes.fromhex(code),f'unit{pc}',pc,module=Unit(codes,imports))
           for pc,code in codes.items()}
    return '\n'.join(link(units))+"""
static int module_test(void){
    B memory[4096]={0},image[8]={0,80};
    Guest g={.base=0x10000,.mem=memory,.size=sizeof memory,.budget=500,
             .image=image,.imageBase=0x7000,.imageSize=8};
    U *r=g.r;
    r[4]=0x11000;r[1]=0x2000;r[2]=g.base;r[8]=0x5000;
    write_le(&g,r[2]+8,0x3000,8);
    if(!run_module(&g,0x1000)||r[0]!=43||r[4]!=0x11000)return 0;
    if(!run_module(&g,0x6000)||r[0]!=21)return 0;
    r[1]=0x5001;
    if(run_module(&g,0x1000)||r[4]!=0x11000)return 0;
    if(!run_module(&g,0xd000)||r[0]!=0xa00a)return 0;
    r[1]=0x8000;
    if(run_module(&g,0x1000))return 0;
    r[4]=0x11000;r[1]=0xc000;
    if(run_module(&g,0xb000))return 0;
    r[1]=0xa000;
    if(!run_module(&g,0xb000))return 0;
    r[1]=0xe000;r[0]=~0ULL;r[2]=2;
    if(run_module(&g,0xe100)||r[2]!=1||r[0]!=~1ULL||!g.c)return 0;
    r[0]=0x4000000000000000ULL;
    if(!run_module(&g,0xe200)||r[2]!=~0ULL||r[0]!=0x8000000000000001ULL)return 0;
    r[1]=0x9000;g.budget=1000;
    if(run_module(&g,0x9000)||r[4]!=0x10800)return 0;
    r[8]=0x4000;g.budget=12;
    return !run_module(&g,0x4000)&&!g.budget;
}
"""
