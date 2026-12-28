"""Original indirect-edge, allocation and threading tests for the shipped binary."""
from pathlib import Path
from blocks import compile_body, EXTRA, HOST_SERVICES
import struct

def emit():
    print(Path(__file__).with_name('runtime.h').read_text())
    print(r'''
static int win_GetCurrentProcessId(Guest *g){g->r[0]=(W)getpid();return 1;}
static int win_GetSystemTimeAsFileTime(Guest *g){
    struct timespec t;
    if(!valid(g,g->r[1],8)||clock_gettime(CLOCK_REALTIME,&t))return 0;
    U value=((U)t.tv_sec+11644473600ULL)*10000000ULL+(U)t.tv_nsec/100;
    write_le(g,g->r[1],value,8);return 1;
}
static int win_QueryPerformanceCounter(Guest *g){
    struct timespec t;
    if(!valid(g,g->r[1],8)||clock_gettime(CLOCK_MONOTONIC,&t))return 0;
    write_le(g,g->r[1],(U)t.tv_sec*1000000000ULL+(U)t.tv_nsec,8);
    g->r[0]=1;return 1;
}
static int win_QueryPerformanceFrequency(Guest *g){
    if(!valid(g,g->r[1],8))return 0;
    write_le(g,g->r[1],1000000000ULL,8);g->r[0]=1;return 1;
}
static int host_service(Guest *g,W id){
    switch(id){
''')
    for n,fn in enumerate(HOST_SERVICES,1):
        print(f'case {n}:return win_{fn}(g);')
    print('default:return 0;}}')
    for fn in EXTRA:
        print(compile_body(bytes.fromhex('ff15fa0f0000c3'),'api_'+fn,
                           imports={0x2000:('kernel32.dll',fn)},runtime=True))
    for name,body in [('reg_call','ffd1 83c001 c3'),('ptr_call','ff5108 83c001 c3'),
                      ('reg_tail','ffe1'),('ptr_tail','ff6108'),('rip_call','ff15faff0000 c3')]:
        print(compile_body(bytes.fromhex(body),name,regions={
            0x3000:bytes.fromhex('b815000000 c3'),
            0x4000:bytes.fromhex('e8fb0f0000 01c0 c3'),
            0x5000:bytes.fromhex('b815000000 c3')},targets={0x1000:[0x3000,0x4000]}))
    # Win64 worker saves its parameter, records its ID and reads main's TLS index.
    data=bytearray()
    imports={}
    def call(fn):
        slot=0x9000+8*len(imports)
        imports[slot]=('kernel32.dll',fn)
        data.extend(b'\xff\x15'+struct.pack('<i',slot-(0x8000+len(data)+6)))
    data.extend(bytes.fromhex('53 4889cb 4883ec20'))
    call('GetCurrentThreadId')
    data.extend(bytes.fromhex('8903 8b4b04'))
    call('TlsGetValue')
    data.extend(bytes.fromhex('48894308 8b4b04 8b13'))
    call('TlsSetValue')
    data.extend(bytes.fromhex('8b4b04'))
    call('TlsGetValue')
    data.extend(bytes.fromhex('48894310 4883c420 5b c3'))
    print(compile_body(bytes(data),'worker_aot',0x8000,imports,runtime=True))
    print(Path(__file__).with_name('runtime_checks.c').read_text())
