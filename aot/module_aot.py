"""Link separately lowered units by guest VA. Only generated functions are callable."""
from blocks import compile_body, Unsupported, HEADER, CONDITION
import struct

def bind_slots(image,base,slots,units):
    """Make address-taken imports callable via fixed guest VAs outside the PE."""
    mapped=bytearray(image)
    first=base+((len(image)+65535)&~65535)
    bound={}
    for index,(slot,symbol) in enumerate(sorted(slots.items())):
        if not base<=slot<=base+len(image)-8:raise ValueError('IAT slot outside PE')
        pc=first+16*index
        if pc in units:raise ValueError('Import address collision')
        offset=slot-pc-6
        if not -(1<<31)<=offset<1<<31:raise ValueError('IAT out of range')
        try:
            body=compile_body(b'\xff\x25'+struct.pack('<i',offset),'unit'+str(pc),pc,module=Unit((),slots))
        except Unsupported:continue
        units[pc]=body
        struct.pack_into('<Q',mapped,slot-base,pc)
        bound[pc]=symbol
    for i,fn in enumerate(CONDITION):
        pc=first+0x1000000+16*(i+1)
        if pc in units:raise ValueError('Service address collision')
        symbol='kernel32.dll!'+fn
        units[pc]=compile_body(bytes.fromhex('ff2502000000'),'unit'+str(pc),pc,
                               module=Unit((),{pc+8:symbol}))
        bound[pc]=symbol
    return bytes(mapped),bound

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
typedef struct {U caller,pc,sp,depth,cursor,end;W check,exitIndex;U *once;} Initializers;
"""
# Status 4/5 runs CRT constructor arrays, with 5 stopping at a nonzero result.
LOOP="""
    Flight f={0};
    Continuation stack[256];
    Initializers init[16];
    U depth=0,resume=0,count=0;
    for(;;){
        int status=step_unit(g,&f,entry,resume);
        if(status==0)return 0;
process_status:
        if(status>=4&&status<=8){
            U a=g->r[1],b=g->r[2],sp=g->r[4];
            W exitIndex=0;
            U *once=0;
            if(status==8){
                B *ptr=writable(g,a,8);
                if(!ptr||(a&7)||((U)ptr&7))return 0;
                once=(U*)ptr;
                U expected=0;
                if(!__atomic_compare_exchange_n(once,&expected,1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)){
                    if(expected!=2)return 0;
                    g->r[0]=1;once=0;
                }
                a=b=0;
            }else if(status>=6){
                int idx=crt_table(g,status==7?0:a,0);
                if(idx<0||(status==6&&idx==0))return 0;
                exitIndex=(W)idx+1;a=b=0;
            }
            if(count==16||b<a||((a|b)&7))return 0;
            if(f.resume){
                if(!valid(g,sp-8,8))return 0;
                write_le(g,sp-8,f.resume,8);
            }
            init[count++]=(Initializers){entry,f.resume,sp,depth,a,b,status==5,exitIndex,once};
            if(status==5)g->r[0]=0;
            status=4;
        }else if(status==1&&count&&init[count-1].depth==depth){
            Initializers *c=&init[count-1];
            U slot=c->sp-(c->pc?56:48);
            if(g->r[4]!=slot||!valid(g,slot,8)||read_le(g,slot,8)!=~0ULL)return 0;
            g->r[4]=c->sp;
            if(c->once){
                __atomic_store_n(c->once,(W)g->r[0]?2:0,__ATOMIC_RELEASE);
                c->once=0;
            }
            if(c->check&&(W)g->r[0])c->cursor=c->end;
            status=c->check?5:4;
        }
        if(status==4||status==5){
            Initializers *c=&init[count-1];
            U target=0;
            if(c->once){
                target=g->r[2];if(!target)return 0;
                g->r[2]=g->r[8];g->r[8]=0;
            }
            if(c->exitIndex){
                ModuleCRT *crt=g->crt;
                W i=c->exitIndex-1;
                U table=crt->table[i],first=crt->storage+2048*i;
                if(crt->used[i]){
                    target=read_le(g,first+8*--crt->used[i],8);
                    if(!target||(table&&!store_guest(g,table+8,first+8*crt->used[i],8)))return 0;
                }else{
                    if(table)for(W j=0;j<3;j++)if(!store_guest(g,table+8*j,0,8))return 0;
                    g->r[0]=0;
                }
            }
            while(c->cursor<c->end&&!target){
                if(!g->budget)return 0;
                g->budget--;
                const B *ptr=readable(g,c->cursor,8);
                if(!ptr)return 0;
                __builtin_memcpy(&target,ptr,8);
                c->cursor+=8;
            }
            if(target){
                U space=c->pc?56:48;
                if(!compiled(target)||!valid(g,c->sp-space,space))return 0;
                g->r[4]=c->sp-space;
                write_le(g,g->r[4],~0ULL,8);
                entry=target;resume=0;
                continue;
            }
            if(c->check)g->r[0]=(W)g->r[0];
            entry=c->caller;resume=c->pc;
            count--;
            if(resume){
                if(read_le(g,c->sp-8,8)!=resume)return 0;
                continue;
            }
            status=1;
            goto process_status;
        }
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

def link(units,dense=False):
    yield PRELUDE
    yield from units.values()
    if dense:
        yield 'static const U entries[]={'+','.join(f'{pc}ULL' for pc in sorted(units))+'};'
        yield '''static W lookup(U pc){
            W lo=0,hi=sizeof(entries)/sizeof(U);
            while(lo<hi){
                W mid=lo+(hi-lo)/2;
                if(entries[mid]==pc)return mid;
                if(entries[mid]<pc)lo=mid+1;else hi=mid;
            }
            return ~0u;
        }
        static int compiled(U pc){return lookup(pc)!=~0u;}
        static int step_unit(Guest *g,Flight *f,U entry,U resume){switch(lookup(entry)){'''
        for i,pc in enumerate(sorted(units)):
            yield f'case {i}:return unit{pc}(g,f,resume);'
        yield 'default:return 0;}}'
        yield 'static int run_module(Guest *g,U entry){'
        yield LOOP
        return
    yield 'static int compiled(U entry){switch(entry){'
    for pc in sorted(units):yield f'case {pc}ULL:return 1;'
    yield 'default:return 0;}}'
    yield 'static int step_unit(Guest *g,Flight *f,U entry,U resume){switch(entry){'
    for pc in sorted(units):yield f'case {pc}ULL:return unit{pc}(g,f,resume);'
    yield 'default:return 0;}}'
    yield 'static int run_module(Guest *g,U entry){'
    yield LOOP

def fixture():
    from blocks import SRW,CRT_EXTRA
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
    codes.update({0xf100:'ff1502000000 c3',0xf110:'ff2502000000',
                  0xf120:'49ffc2 31c0 c3',0xf130:'49ffc2 b807000000 c3',
                  0xf140:'e8dbffffff c3'})
    imports.update({0xf108:'ucrtbase.dll!_initterm_e',0xf118:'api-ms-win-crt-runtime-l1-1-0.dll!_initterm'})
    # A translated WndProc returns wParam + lParam + message + hwnd.
    codes.update({0xf150:'ff1502000000 c3',0xf160:'ff2502000000',
                  0xf170:'4c89c0 4c01c8 4801d0 4801c8 c3'})
    imports.update({0xf158:'user32.dll!DispatchMessageW',0xf168:'user32.dll!SendMessageW'})
    services=dict(CRT_EXTRA)
    services['kernel32.dll']=SRW+('SetCriticalSectionSpinCount',)
    labels=[]
    for dll,functions in services.items():
        for fn in functions:
            pc=0x10000+16*len(labels)
            codes[pc]='ff1502000000 c3'
            imports[pc+8]=dll+'!'+fn
            labels.append(f'enum {{ test_{fn}_{pc}={pc} }};' if any(
                line.startswith(f'enum {{ test_{fn}=') for line in labels) else f'enum {{ test_{fn}={pc} }};')
    # Original DllMain-like entry. Save reason, read TEB and call through IAT.
    codes[0x200000]='899100080000 65488b042530000000 48898108080000 488b8120000000 ffd0 c3'
    codes[0x200100]='49ffc2 b801000000 c3'
    codes[0x200110]='4d01d2 b801000000 c3'
    for j,fn in enumerate(('_initialize_onexit_table','_register_onexit_function','_execute_onexit_table')):
        pc=0x200200+16*j
        codes[pc]='ff1502000000 c3'
        imports[pc+8]='ucrtbase.dll!'+fn
    units={pc:compile_body(bytes.fromhex(code),f'unit{pc}',pc,module=Unit(codes,imports))
           for pc,code in codes.items()}
    bind_slots(bytes(4096),0x200000,{0x200020:'kernel32.dll!GetCurrentThreadId'},units)
    return '\n'.join(link(units))+'\n'+'\n'.join(labels)+"""
static int module_test(void){
    B memory[4096]={0},image[8]={0,80};
    Guest g={.base=0x10000,.mem=memory,.size=sizeof memory,.budget=500,
             .image=image,.imageBase=0x7000,.imageSize=8};
    U *r=g.r;
    WindowState window={.hwnd=WINDOW_HANDLE,.proc=0xf170};
    g.window=&window;r[4]=0x11000;r[1]=g.base;
    g.tid=5;
    if(!run_module(&g,test_InitializeSRWLock)||!run_module(&g,test_AcquireSRWLockShared))return 0;
    g.tid=6;
    if(!run_module(&g,test_TryAcquireSRWLockShared)||!r[0]||
       !run_module(&g,test_TryAcquireSRWLockExclusive)||r[0]||
       !run_module(&g,test_ReleaseSRWLockShared))return 0;
    g.tid=5;
    if(!run_module(&g,test_ReleaseSRWLockShared)||!run_module(&g,test_AcquireSRWLockExclusive))return 0;
    g.tid=6;
    if(run_module(&g,test_ReleaseSRWLockExclusive)||!run_module(&g,test_TryAcquireSRWLockShared)||r[0])return 0;
    g.tid=5;
    if(!run_module(&g,test_ReleaseSRWLockExclusive)||read_le(&g,r[1],8))return 0;
    r[2]=123;
    if(!run_module(&g,test_SetCriticalSectionSpinCount)||r[0]||read_le(&g,r[1]+32,8)!=123)return 0;
    r[2]=42;
    if(!run_module(&g,test_SetCriticalSectionSpinCount)||r[0]!=123)return 0;
    r[1]=g.base+256;r[2]=g.base+272;r[8]=2;
    __builtin_memcpy(memory+256,"abc",4);__builtin_memcpy(memory+272,"abd",4);
    if(!run_module(&g,test_strncmp)||r[0]||!run_module(&g,test_strcmp)||(int)r[0]>=0)return 0;
    r[2]='c';
    if(!run_module(&g,test_strchr)||r[0]!=r[1]+2||!run_module(&g,test_memchr)||r[0])return 0;
    r[2]=r[1];r[1]+=16;r[8]=6;
    write_le(&g,r[2],0x00320034002d0020ULL,8);
    if(!run_module(&g,test_wcsncpy)||r[0]!=r[1]||!run_module(&g,test_wcsncmp)||r[0])return 0;
    if(!run_module(&g,test_wcslen)||r[0]!=4||!run_module(&g,test__wtoi)||(int)r[0]!=-42)return 0;
    r[1]=9;
    if(!run_module(&g,test_iswspace)||!r[0]||!run_module(&g,test_isspace)||!r[0])return 0;
    if(run_module(&g,test_wcslen))return 0;
    g.v[0][0]=(V){0,0x7ff80000,0,0};
    if(!run_module(&g,test__finite)||r[0]||!run_module(&g,test__isnan)||!r[0])return 0;
    g.v[0][0]=(V){0xbfc00000,0,0,0};
    if(!run_module(&g,test_truncf)||g.v[0][0][0]!=0xbf800000)return 0;
    g.tid=0;r[1]=g.base;
    write_le(&g,g.base,WINDOW_HANDLE,8);write_le(&g,g.base+8,256,4);
    write_le(&g,g.base+16,87,8);write_le(&g,g.base+24,0x100000001ULL,8);
    U expected=WINDOW_HANDLE+256+87+0x100000001ULL;
    if(!run_module(&g,0xf150)||r[0]!=expected||r[4]!=0x11000)return 0;
    if(!run_module(&g,0xf160)||r[0]!=expected||r[4]!=0x11000)return 0;
    window.proc=0xdeadbeef;
    if(run_module(&g,0xf160))return 0;
    g.window=0;
    B globals[4]={0};
    g.data=globals;g.dataBase=0x7002;g.dataSize=4;
    if(!store_guest(&g,0x7002,0x1234,2)||globals[0]!=52||globals[1]!=18)return 0;
    if(store_guest(&g,0x7005,0,2)||readable(&g,0x7001,2)||readable(&g,0x7005,2))return 0;
    if(writable(&g,0x7000,1)||readable(&g,0x7002,2)!=globals)return 0;
    g.data=0;g.dataSize=0;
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
    r[1]=g.base;r[2]=g.base;
    if(!run_module(&g,0xf100)||r[0])return 0;
    write_le(&g,g.base,0xf140,8);write_le(&g,g.base+8,0,8);
    write_le(&g,g.base+16,0xf130,8);write_le(&g,g.base+24,0xf120,8);
    r[2]+=32;
    if(!run_module(&g,0xf100)||r[0]!=7||r[10]!=2||r[4]!=0x11000)return 0;
    r[4]-=8;
    if(!run_module(&g,0xf110)||r[10]!=5||r[4]!=0x10ff8)return 0;
    r[4]+=8;
    write_le(&g,g.base,0xf121,8);
    if(run_module(&g,0xf100)||r[4]!=0x11000)return 0;
    r[1]=0x9000;g.budget=1000;
    if(run_module(&g,0x9000)||r[4]!=0x10800)return 0;
    r[8]=0x4000;g.budget=12;
    return !run_module(&g,0x4000)&&!g.budget;
}
"""
