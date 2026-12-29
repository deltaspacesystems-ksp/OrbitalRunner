"""Static block compiler. No instruction stream or decoder is shipped on iOS."""
from pathlib import Path
from bisect import bisect_right
from iced_x86 import (Decoder, Register as R, RegisterExt as RE, Mnemonic as M,
                      OpKind as K, MemorySizeExt, EncodingKind, Code, RflagsBits)
from lift import require, Unsupported, reg, address
from lanes import lanes, LANES
from integer import integer, conditions, flag_expr, SHIFT, shift, LOCKED

from window_cases import WINDOW

HEADER = Path(__file__).with_name('guest.h').read_text()
HEADER += '\n' + Path(__file__).with_name('guest_services.h').read_text()
HEADER += '\n' + Path(__file__).with_name('guest_imports.h').read_text()
HEADER += '\n' + Path(__file__).with_name('window.h').read_text()
IMPORTS = {
    'user32.dll': WINDOW,
    'kernel32.dll': ('GetLastError','SetLastError'),
    'vcruntime140.dll': ('memcpy','memmove','memcmp','memset'),
    'api-ms-win-crt-string-l1-1-0.dll': ('strlen',),
}
EXTRA = ('GetProcessHeap','HeapAlloc','HeapFree','VirtualAlloc','VirtualFree',
         'GetCurrentThreadId','CreateThread','CloseHandle','WaitForSingleObject',
         'WaitForSingleObjectEx','TlsAlloc','TlsFree','TlsGetValue','TlsSetValue')
HOST_SERVICES=EXTRA+('GetSystemTimeAsFileTime','QueryPerformanceCounter','QueryPerformanceFrequency','GetCurrentProcessId')
CONDITION=('InitializeConditionVariable','SleepConditionVariableCS','WakeAllConditionVariable')
HOST_SERVICES+=CONDITION
HOST_MORE=('SleepConditionVariableSRW','WakeConditionVariable','SwitchToThread','Sleep',
           'GlobalMemoryStatusEx','SetUnhandledExceptionFilter')
HOST_SYSTEM=('UnhandledExceptionFilter','GetSystemInfo','K32GetProcessMemoryInfo')
HOST_COM=('CoTaskMemAlloc','CoTaskMemFree')
HOST_MATH=('logf','expf','powf','sinf','cosf','tanf','acosf','atanf')
HOST_SERVICES+=HOST_MORE+HOST_MATH+HOST_SYSTEM+HOST_COM
# C functions taking only the guest context, by exporting DLL.
STRTO=('strtol','strtoul','wcstol','wcstoul','_strtoi64','_wcstoi64','_strtoui64','_wcstoui64','_wtoi64')
DIRECT={
    'kernel32.dll':{fn:'win_'+fn for fn in (
        'GetCurrentProcess','OutputDebugStringW','TerminateProcess','RtlLookupFunctionEntry','RtlVirtualUnwind','GetCommandLineW',
        'GetACP','GetUserDefaultLocaleName','GetLocaleInfoEx','GetUserPreferredUILanguages')},
    'vcruntime140.dll':{fn:'crt_'+fn for fn in ('strstr','wcsstr')},
    'api-ms-win-crt-string-l1-1-0.dll':{fn:'crt_'+fn for fn in ('wcscpy','iswalpha','iswalnum','iswdigit')},
    'api-ms-win-crt-convert-l1-1-0.dll':{fn:'crt_'+fn for fn in STRTO},
    'api-ms-win-crt-math-l1-1-0.dll':{'modf':'crt_modf'},
    'api-ms-win-crt-heap-l1-1-0.dll':{'realloc':'crt_realloc'},
    'api-ms-win-crt-environment-l1-1-0.dll':{'getenv':'crt_getenv'},
    'api-ms-win-crt-runtime-l1-1-0.dll':{fn:'guest_terminate' for fn in (
        'abort','_invoke_watson','_invalid_parameter_noinfo_noreturn')},
}
MUTEX={'_Mtx_init_in_situ':1,'_Mtx_lock':2,'_Mtx_unlock':4,'_Mtx_destroy_in_situ':5}
FORMAT={'__stdio_common_vsprintf':1,'__stdio_common_vswprintf':2}
EXCEPTION_SERVICES={
    '?__ExceptionPtrCreate@@YAXPEAX@Z':'exception_create',
    '?__ExceptionPtrDestroy@@YAXPEAX@Z':'exception_destroy',
    '?__ExceptionPtrToBool@@YA_NPEBX@Z':'exception_bool',
    '?__ExceptionPtrCopy@@YAXPEAXPEBX@Z':'exception_copy',
}
CRITICAL=('InitializeCriticalSection','InitializeCriticalSectionEx','EnterCriticalSection',
          'TryEnterCriticalSection','LeaveCriticalSection','DeleteCriticalSection')
SRW=('InitializeSRWLock','AcquireSRWLockShared','AcquireSRWLockExclusive',
     'TryAcquireSRWLockShared','TryAcquireSRWLockExclusive','ReleaseSRWLockShared','ReleaseSRWLockExclusive')
CRT_EXTRA={
    'api-ms-win-crt-math-l1-1-0.dll':('_finite','_isnan','truncf','trunc','floor','floorf','ceil','ceilf','fabs','fabsf','sqrt','sqrtf'),
    'api-ms-win-crt-string-l1-1-0.dll':('strncmp','wcsncmp','strcmp','wcscmp','wcslen','wcsncpy',
                                        'strchr','wcschr','wcsrchr','isspace','iswspace'),
    'api-ms-win-crt-convert-l1-1-0.dll':('_wtoi','atoi'),
    'vcruntime140.dll':('strchr','wcschr','wcsrchr','memchr','strcmp','strncmp','wcslen','wcscmp','wcsncmp'),
}

def import_table(pe):
    pe.parse_data_directories(directories=[1,13])
    return {i.address:dll.dll.decode(errors='replace').lower()+'!'+(
            i.name.decode(errors='replace') if i.name else '#'+str(i.ordinal))
            for attr in ('DIRECTORY_ENTRY_IMPORT','DIRECTORY_ENTRY_DELAY_IMPORT')
            for dll in getattr(pe,attr,[]) for i in dll.imports}

def module_import(unit,i,returns):
    slot=i.ip_rel_memory_address
    symbol=unit.iat.get(slot,'') if isinstance(unit.iat,dict) else ''
    dll,_,fn=symbol.partition('!')
    crt=dll in ('api-ms-win-crt-runtime-l1-1-0.dll','ucrtbase.dll')
    once=dll=='msvcp140.dll' and fn=='?_Execute_once@std@@YAHAEAUonce_flag@1@P6AHPEAX1PEAPEAX@Z1@Z'
    if dll=='user32.dll' and fn in ('DispatchMessageW','SendMessageW'):
        # Tail-dispatch the four WndProc arguments via the normal checked AOT
        # call path. The original caller already reserved Win64 shadow space.
        resume=i.next_ip if i.mnemonic==M.CALL else 0
        if resume:returns.add(resume)
        unit.imports.add(symbol)
        unit.indirect.add(i.ip)
        return ['g->imported=1;',
                f'int ready=window_prepare(g,{int(fn=="DispatchMessageW")});',
                'if(!ready)return 0;',
                f'if(ready==2){{f->next=g->window->proc;f->resume={resume}ULL;return {2 if resume else 3};}}',
                f'goto L{resume};' if resume else 'return 1;']
    if once or (crt and fn in ('_initterm','_initterm_e','_execute_onexit_table','_cexit')):
        resume=i.next_ip if i.mnemonic==M.CALL else 0
        if resume:returns.add(resume)
        unit.imports.add(symbol)
        unit.indirect.add(i.ip)
        status=8 if once else {'_initterm':4,'_initterm_e':5,'_execute_onexit_table':6,'_cexit':7}[fn]
        return [f'g->imported=1;f->resume={resume}ULL;return {status};']
    stack_args=fn in ('CreateThread','PeekMessageW','CreateWindowExW','RtlVirtualUnwind') or fn in FORMAT
    if fn in DIRECT.get(dll,()):
        call=DIRECT[dll][fn]+'(g)'
    elif dll=='kernel32.dll' and fn=='RtlCaptureContext':
        # The saved state is the caller's, immediately after this call returns.
        if i.mnemonic==M.CALL:call=f'guest_capture(g,{i.next_ip}ULL,g->r[4])'
        else:call='valid(g,g->r[4],8)&&guest_capture(g,read_le(g,g->r[4],8),g->r[4]+8)'
    elif dll=='msvcp140.dll' and fn in MUTEX:
        call=f'guest_mutex(g,{MUTEX[fn]})'
    elif dll=='api-ms-win-crt-stdio-l1-1-0.dll' and fn in FORMAT:
        call=f'guest_format(g,{FORMAT[fn]})'
    elif (dll=='api-ms-win-crt-math-l1-1-0.dll' and fn in HOST_MATH) or (dll=='ole32.dll' and fn in HOST_COM):
        call=f'g->service && g->service(g,{HOST_SERVICES.index(fn)+1})'
    elif dll=='kernel32.dll' and fn in SRW:
        call=f'guest_srw(g,{SRW.index(fn)})'
    elif dll=='kernel32.dll' and fn=='SetCriticalSectionSpinCount':
        call='guest_spin(g)'
    elif fn in CRT_EXTRA.get(dll,()):
        call=f'crt_{fn}(g)'
    elif dll=='kernel32.dll' and fn in CRITICAL:
        call=f'guest_critical(g,{CRITICAL.index(fn)})'
    elif dll=='vcruntime140.dll' and fn=='__vcrt_InitializeCriticalSectionEx':
        call='guest_critical(g,1)'
    elif dll=='msvcp140.dll' and fn in EXCEPTION_SERVICES:
        call=f'win_{EXCEPTION_SERVICES[fn]}(g)'
    elif crt and fn in ('_initialize_onexit_table','_register_onexit_function','_crt_atexit',
                       '_configure_narrow_argv','_initialize_narrow_environment'):
        call=f'win_{fn}(g)'
    elif dll=='kernel32.dll' and fn in HOST_SERVICES:
        call=f'g->service && g->service(g,{HOST_SERVICES.index(fn)+1})'
    elif dll=='vcruntime140.dll' and fn=='__std_type_info_destroy_list':
        call='win___std_type_info_destroy_list(g)'
    elif dll in ('vcruntime140.dll','api-ms-win-crt-string-l1-1-0.dll') and fn=='strrchr':
        call='win_strrchr(g)'
    elif dll=='api-ms-win-crt-string-l1-1-0.dll' and fn in ('strncpy','strncat'):
        call=f'guest_strn(g,{int(fn=="strncat")})'
    elif dll=='api-ms-win-crt-heap-l1-1-0.dll' and fn in ('malloc','free'):
        call=f'crt_heap(g,{int(fn=="free")})'
    elif fn in IMPORTS.get(dll,()) or (dll=='kernel32.dll' and fn in (
            'InitializeSListHead','IsProcessorFeaturePresent','DisableThreadLibraryCalls',
            'GetModuleHandleExA','FreeLibrary','GetModuleFileNameA','SetErrorMode','LoadLibraryA',
            'GetModuleHandleW','GetProcAddress')):
        call=f'win_{fn}(g)'
    elif getattr(unit,'trap_missing',False):
        unit.missing.add(symbol)
        return ['return 0;']
    else:raise Unsupported('unlinked import')
    unit.imports.add(symbol)
    lines=['g->imported=1;']
    if i.mnemonic==M.CALL:
        lines+=['if(!valid(g,r[4]-8,8))return 0;',f'write_le(g,r[4]-8,{i.next_ip}ULL,8);']
    if i.mnemonic==M.JMP and stack_args:
        lines+=['if(!valid(g,r[4],8))return 0;r[4]+=8;',f'int ok=({call});r[4]-=8;return ok;']
    else:
        lines+=[f'if(!({call}))return 0;', 'return 1;' if i.mnemonic==M.JMP else f'goto L{i.next_ip};']
    return lines
UDP=('socket','closesocket','bind','sendto','recvfrom','WSAGetLastError')
GRAPHICS = {7:'VSSetConstantBuffers',20:'DrawIndexedInstanced',21:'DrawInstanced',48:'UpdateSubresource',
            3:'CreateBuffer',12:'DrawIndexed',13:'Draw',18:'IASetVertexBuffers',
            19:'IASetIndexBuffer',24:'IASetPrimitiveTopology',44:'RSSetViewports',50:'ClearRenderTargetView'}
COND = {M.JE:'z', M.JNE:'!z', M.JB:'c', M.JAE:'!c', M.JBE:'c||z',
        M.JA:'!c&&!z', M.JL:'s!=o', M.JGE:'s==o', M.JG:'!z&&s==o',
        M.JLE:'z||s!=o', M.JS:'s', M.JNS:'!s', M.JO:'o', M.JNO:'!o'}
CMOV=conditions(COND,'CMOV')
SETCC=conditions(COND,'SET')
VECTOR = {}
for op,names in [('+','ADDPS PADDD'),('-','SUBPS PSUBD'),('*','MULPS PMULLD'),
                 ('^','XORPS PXOR'),('&','ANDPS PAND'),('|','ORPS POR')]:
    for name in names.split():
        for prefix in ('','V'):
            VECTOR[getattr(M,prefix+name)] = (op, name in ('ADDPS','SUBPS','MULPS'))

VMOVE = {getattr(M,prefix+n):n in ('MOVAPS','MOVAPD','MOVDQA')
         for prefix in ('','V') for n in ('MOVAPS','MOVAPD','MOVDQA','MOVUPS','MOVUPD','MOVDQU')}

def move_vector(i):
    require(i.encoding in (EncodingKind.LEGACY,EncodingKind.VEX) and i.op_count==2)
    store=i.op0_kind==K.MEMORY
    load=i.op1_kind==K.MEMORY
    register=i.op1_register if store else i.op0_register
    w=RE.size(register)
    require(w in (16,32))
    first=R.XMM0 if w==16 else R.YMM0
    idx=register-first
    require(0<=idx<16)
    out=[]
    if store or load:
        require(MemorySizeExt.size(i.memory_size)==w)
        out.append(f'U p={address(i)};')
        if store: out.append(f'B *dst=writable(g,p,{w});if(!dst)return 0;')
        else: out.append(f'const B *src=readable(g,p,{w});if(!src)return 0;')
        if VMOVE[i.mnemonic]:out.append(f'if(p%{w})return 0;')
        for h in range(w//16):
            val=f'&g->v[{idx}][{h}]'
            ptr=f'dst+{h*16}' if store else f'src+{h*16}'
            dst,src=(ptr,val) if store else (val,ptr)
            out.append(f'__builtin_memcpy({dst},{src},16);')
    else:
        other=i.op1_register-first
        require(0<=other<16)
        for h in range(w//16):
            out.append(f'g->v[{idx}][{h}]=g->v[{other}][{h}];')
    if not store and w==16 and i.encoding==EncodingKind.VEX:
        out.append(f'g->v[{idx}][1]=(V){{0}};')
    return out

def vector(i):
    require(i.encoding in (EncodingKind.LEGACY,EncodingKind.VEX))
    vex = i.encoding==EncodingKind.VEX
    require(i.op_count==2+vex and all(i.op_kind(n)==K.REGISTER for n in range(i.op_count-1)))
    w=RE.size(i.op0_register)
    require(w in (16,32))
    first=R.XMM0 if w==16 else R.YMM0
    d,a,b=[i.op_register(j)-first for j in (0,int(vex),1+int(vex))]
    require(all(0<=v<16 for v in (a,d)))
    op,fp=VECTOR[i.mnemonic]
    cast='(F)' if fp else ''
    result=[]
    if i.op_kind(i.op_count-1)==K.MEMORY:
        require(MemorySizeExt.size(i.memory_size)==w)
        result.append(f'U p={address(i)};const B *src=readable(g,p,{w});if(!src)return 0;')
        if not vex:result.append('if(p&15)return 0;')
        result.append(f'V rhs[{w//16}];__builtin_memcpy(rhs,src,{w});')
        right='rhs'
    else:
        require(0<=b<16)
        right=f'g->v[{b}]'
    for h in range(w//16):
        result.append(f'g->v[{d}][{h}]=(V)({cast}g->v[{a}][{h}]{op}{cast}{right}[{h}]);')
    if vex and w==16:
        result.append(f'g->v[{d}][1]=(V){{0}};')
    return result

SCALAR_VECTOR={Code.MOVSS_XMM_XMMM32:4,Code.MOVSS_XMMM32_XMM:4,
               Code.MOVSD_XMM_XMMM64:8,Code.MOVSD_XMMM64_XMM:8}

def move_lane(i):
    # Legacy scalar loads clear the remaining low 128 bits. Register moves
    # preserve them. Neither form changes the upper 128 bits of YMM.
    width=SCALAR_VECTOR[i.code]
    if i.op0_kind==K.MEMORY:
        src=i.op1_register-R.XMM0
        require(0<=src<16)
        return [f'B *dst=writable(g,{address(i)},{width});if(!dst)return 0;',
                f'__builtin_memcpy(dst,&g->v[{src}][0],{width});']
    dst=i.op0_register-R.XMM0
    require(0<=dst<16)
    if i.op1_kind==K.MEMORY:
        return [f'const B *src=readable(g,{address(i)},{width});if(!src)return 0;',
                f'g->v[{dst}][0]=(V){{0}};__builtin_memcpy(&g->v[{dst}][0],src,{width});']
    src=i.op1_register-R.XMM0
    require(0<=src<16)
    return [f'g->v[{dst}][0][{lane}]=g->v[{src}][0][{lane}];' for lane in range(width//4)]

COPY={Code.MOVSB_M8_M8:1,Code.MOVSW_M16_M16:2,Code.MOVSD_M32_M32:4,Code.MOVSQ_M64_M64:8}
FILL={Code.STOSB_M8_AL:1,Code.STOSW_M16_AX:2,Code.STOSD_M32_EAX:4,Code.STOSQ_M64_RAX:8}
PREFETCH={M.PREFETCHT0,M.PREFETCHT1,M.PREFETCHT2,M.PREFETCHNTA,M.PREFETCHW}

def string_move(i):
    # Win64 calls start with DF clear. STD remains unsupported, so forward
    # copies can preserve x86 overlap semantics by moving one element at a time.
    require(i.op0_kind==K.MEMORY_ESRDI and not i.has_repne_prefix)
    repeat=i.has_rep_prefix
    n=COPY.get(i.code) or FILL[i.code]
    lines=['U count=r[1];if(count>g->budget)return 0;g->budget-=count;while(count--){'] if repeat else []
    if i.code in COPY:
        lines.extend([f'const B *src=readable(g,r[6],{n});if(!src)return 0;U v=0;',
                      f'__builtin_memcpy(&v,src,{n});if(!store_guest(g,r[7],v,{n}))return 0;r[6]+={n};'])
    else:lines.append(f'if(!store_guest(g,r[7],r[0],{n}))return 0;')
    lines.append(f'r[7]+={n};')
    if repeat:lines.append('r[1]--;}')
    return lines

def scalar(i):
    m=i.mnemonic
    if m in (M.MFENCE,M.SFENCE,M.LFENCE):return ['__atomic_thread_fence(__ATOMIC_SEQ_CST);']
    if m in PREFETCH:
        return [f'const B *p=readable(g,{address(i)},1);if(p)__builtin_prefetch(p,{int(m==M.PREFETCHW)},{0 if m==M.PREFETCHNTA else 3});']
    if i.code in COPY or i.code in FILL:return string_move(i)
    if i.code in LANES:return lanes(i)
    if m in SHIFT:return shift(i)
    if i.code in SCALAR_VECTOR:return move_lane(i)
    if m in (M.NOP,M.PAUSE):return []
    if m==M.CDQ:return ['r[2]=0u-((W)r[0]>>31);']
    if m==M.CQO:return ['r[2]=0ULL-(r[0]>>63);']
    if m==M.CWD:return ['r[2]=(r[2]&~65535ULL)|((0ULL-((r[0]>>15)&1))&65535ULL);']
    if m in (M.CBW,M.CWDE,M.CDQE):
        n={M.CBW:8,M.CWDE:16,M.CDQE:32}[m]
        sign=1<<(n-1)
        high='(r[0]&~65535ULL)|' if m==M.CBW else ''
        return [f'r[0]={high}((((r[0]&{2*sign-1}ULL)^{sign}ULL)-{sign}ULL)&{(1<<(2*n))-1}ULL);']
    if m in (M.PUSH,M.POP):
        require(i.op0_kind==K.REGISTER and RE.size(i.op0_register)==8)
        d=reg(i.op0_register)
        require(d!='r[4]')
        if m==M.PUSH:
            return ['if(!valid(g,r[4]-8,8))return 0;',f'r[4]-=8;write_le(g,r[4],{d},8);']
        return ['if(!valid(g,r[4],8))return 0;',f'{d}=read_le(g,r[4],8);r[4]+=8;']
    return integer(i,CMOV,SETCC)

def destination(i):
    if i.op0_kind==K.REGISTER:
        require(RE.size(i.op0_register)==8)
        return [f'U dst={reg(i.op0_register)};']
    require(i.op0_kind==K.MEMORY and MemorySizeExt.size(i.memory_size)==8)
    return [f'const B *slot=readable(g,{address(i)},8);if(!slot)return 0;',
            'U dst;__builtin_memcpy(&dst,slot,8);']

def compile_body(raw,name,base=0x1000,imports=None,*,regions=None,targets=None,runtime=False,graphics=False,
                 entry=None,max_steps=512,trace=None,module=None):
    """Compile a closed region. Any unrecognised reachable edge rejects the region."""
    # Branch tables are per instruction address, never host function pointers.
    parts=dict(regions or {})
    require(base not in parts)
    parts[base]=raw
    starts=sorted(parts)
    require(all(a+len(parts[a])<=b for a,b in zip(starts,starts[1:])))
    entry=base if entry is None else entry
    todo=[entry]
    blocks={}
    returns=set()
    used=set()
    while todo:
        pc=todo.pop()
        if pc in blocks: continue
        if len(blocks)>=max_steps: raise Unsupported("instruction budget")
        start=starts[bisect_right(starts,pc)-1]
        chunk=parts[start]
        if not start<=pc<start+len(chunk): raise Unsupported("outside")
        i=Decoder(64,chunk[pc-start:pc-start+15],ip=pc).decode()
        if trace is not None: trace[pc]=i.code
        if i.has_lock_prefix and not ((i.mnemonic==M.XCHG or i.mnemonic in LOCKED) and i.op0_kind==K.MEMORY):
            raise Unsupported("locked operation")
        if i.has_segment_prefix and not (module is not None and i.segment_prefix==R.GS
                and i.code==Code.MOV_R64_RM64 and i.op1_kind==K.MEMORY
                and i.memory_base==R.NONE and i.memory_index==R.NONE
                and i.memory_displacement in (8,16,48,88,96)):
            raise Unsupported("segment prefix")
        require(not i.is_invalid)
        nxt=i.next_ip
        require(used.isdisjoint(range(pc,nxt)))
        used.update(range(pc,nxt))
        m=i.mnemonic
        lines=[]
        if i.has_segment_prefix:
            lines=[f'U p=g->teb+{i.memory_displacement};if(!g->teb||p<g->teb||!valid(g,p,8))return 0;',
                   f'{reg(i.op0_register)}=read_le(g,p,8);']
        elif module is not None and m==M.CPUID:
            lines=['g->imported=1;guest_cpuid(g);']
        elif module is not None and (m in (M.INT3,M.XGETBV) or (m==M.INT and i.immediate8==0x29)):
            blocks[pc]=['return 0;']
            continue
        elif m==M.RET:
            # MPX is absent on the guest CPU. F2 C3 and F3 C3 are ordinary returns.
            require(i.len==1 or (i.len==2 and i.op_count==0 and (i.has_repne_prefix or i.has_rep_prefix))
                    or (i.code==Code.RETNQ_IMM16 and not i.immediate16))
            lines=['goto leave;'] if module is None else ['return 1;']
        elif module is not None and m in (M.CALL,M.JMP) and i.is_ip_rel_memory_operand and i.ip_rel_memory_address in module.iat:
            lines=module_import(module,i,returns)
        elif module is not None and m in (M.CALL,M.JMP) and (
                i.op0_kind!=K.NEAR_BRANCH64 or m==M.CALL or i.near_branch_target in module.roots):
            if i.op0_kind==K.NEAR_BRANCH64:
                module.direct.add(i.near_branch_target)
                lines=[f'U dst={i.near_branch_target}ULL;']
            else:
                lines=destination(i)
                module.indirect.add(pc)
            if m==M.CALL:
                returns.add(nxt)
                lines.append(f'f->resume={nxt}ULL;')
            lines.append(f'f->next=dst;return {2 if m==M.CALL else 3};')
        elif m in (M.JMP,M.CALL) and i.is_ip_rel_memory_operand and i.ip_rel_memory_address in (imports or {}):
            dll,fn=imports[i.ip_rel_memory_address]
            allowed=IMPORTS.get(dll.lower(),())
            if runtime and dll.lower()=='kernel32.dll': allowed+=EXTRA
            if runtime and dll.lower()=='ws2_32.dll':allowed+=UDP
            if graphics and dll.lower()=='d3d11.dll':allowed+=('D3D11CreateDevice',)
            if graphics and dll=='internal.com':allowed+=tuple(GRAPHICS.values())
            require(fn in allowed)
            lines=[f'if(!win_{fn}(g))return 0;']
            lines.append('goto leave;' if m==M.JMP else f'goto L{nxt};')
        elif m in COND or m in (M.JMP,M.CALL):
            direct=i.op0_kind==K.NEAR_BRANCH64
            if direct:
                choices=[i.near_branch_target]
            else:
                require(m in (M.CALL,M.JMP))
                choices=sorted(set((targets or {}).get(pc,())))
                if not choices: raise Unsupported("indirect call" if m==M.CALL else "indirect jump")
                require(all(v in parts for v in choices))
                lines.extend(destination(i))
                lines.append('if('+'&&'.join(f'dst!={v}ULL' for v in choices)+')return 0;')
            todo.extend(choices)
            if m==M.CALL:
                returns.add(nxt)
                lines+=['if(!valid(g,r[4]-8,8))return 0;',f'r[4]-=8;write_le(g,r[4],{nxt}ULL,8);depth++;']
            if m in COND:
                cond=flag_expr(COND[m])
                lines.append(f'if({cond})goto L{choices[0]};')
            elif direct: lines.append(f'goto L{choices[0]};')
            else:
                lines.extend(f'if(dst=={v}ULL)goto L{v};' for v in choices)
                lines.append('return 0;')
        elif m in VMOVE:
            lines=move_vector(i)
        else:
            lines=vector(i) if m in VECTOR else scalar(i)
        if m not in (M.JMP,M.RET):
            todo.append(nxt)
            if m!=M.CALL: lines.append(f'goto L{nxt};')
        # A later instruction may not consume undefined overflow, including
        # after a branch merge. Preserve this guard through calls and returns.
        if i.rflags_read & RflagsBits.OF:lines.insert(0,'if(no_of)return 0;')
        dynamic_shift=m in SHIFT
        if not dynamic_shift and i.rflags_modified & RflagsBits.OF:
            lines.insert(0,'no_of=1;' if i.rflags_undefined & RflagsBits.OF else 'no_of=0;')
        zs=RflagsBits.ZF|RflagsBits.SF|RflagsBits.CF
        if not dynamic_shift and i.rflags_modified & zs:
            modified=i.rflags_modified & zs
            lines.insert(0,f'no_zs=(no_zs&~{modified}u)|{i.rflags_undefined & zs}u;')
        if i.rflags_read & zs:lines.insert(0,f'if(no_zs&{i.rflags_read & zs}u)return 0;')
        blocks[pc]=lines
    if module is not None:
        return module.emit(name,entry,blocks,returns)
    body=[f'__attribute__((noinline)) int {name}(Guest *g){{',
          'U *r=g->r,depth=0,ret;W no_of=0,no_zs=0;']
    for pc,lines in blocks.items():
        body.extend([f'L{pc}: {{if(!g->budget)return 0;g->budget--;',*lines,'}'])
    body+=['leave: if(!depth)return 1;', 'if(!valid(g,r[4],8))return 0;',
           'ret=read_le(g,r[4],8);r[4]+=8;depth--;']
    body.extend(f'if(ret=={pc}ULL)goto L{pc};' for pc in sorted(returns))
    return '\n'.join(body+['return 0;}',''])
