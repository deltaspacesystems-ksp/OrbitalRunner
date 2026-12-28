int dispatch_test(void){
    B memory[128]={0};
    Guest g={.base=0x11000,.mem=memory,.size=128,.budget=500};
    U *r=g.r;
    r[4]=g.base+128;
    r[1]=0x4000;
    if(!reg_call(&g)||r[0]!=43||r[4]!=g.base+128)return 0;
    r[1]=0x3000;
    if(!reg_tail(&g)||r[0]!=21)return 0;
    r[1]=g.base;
    write_le(&g,r[1]+8,0x4000,8);
    if(!ptr_tail(&g)||r[0]!=42||!ptr_call(&g)||r[0]!=43)return 0;
    write_le(&g,g.base,0x3000,8);
    if(!rip_call(&g)||r[0]!=21)return 0;
    r[1]=0x5000;
    if(reg_call(&g)||r[4]!=g.base+128)return 0;
    r[1]=g.base+124;
    return !ptr_call(&g);
}
static int heap_checks(Guest *g){
    U *r=g->r;
    if(!api_GetProcessHeap(g))return 0;
    U heap=r[0];
    r[1]=heap;r[2]=8;r[8]=33;
    if(!api_HeapAlloc(g)||!r[0]||r[0]%16)return 0;
    U first=r[0];
    write_le(g,first,255,1);
    if(!api_HeapAlloc(g)||r[0]<first+33)return 0;
    r[8]=first;r[2]=0;
    if(!api_HeapFree(g)||!r[0]||!api_HeapFree(g)||r[0])return 0;
    r[2]=8;r[8]=33;
    if(!api_HeapAlloc(g)||r[0]!=first||read_le(g,first,1))return 0;
    r[8]=~0ULL;
    if(!api_HeapAlloc(g)||r[0])return 0;
    r[1]=0;r[2]=4097;r[8]=0x3000;r[9]=4;
    if(!api_VirtualAlloc(g)||!r[0]||r[0]%4096||r[0]<first+96)return 0;
    r[1]=r[0];r[2]=0;r[8]=0x8000;
    return api_VirtualFree(g)&&r[0];
}
static int thread_checks(Guest *g){
    U *r=g->r,handles[2];
    if(!api_GetCurrentThreadId(g)||r[0]!=1||!api_TlsAlloc(g)||r[0]>=16)return 0;
    U index=r[0];
    r[1]=index;r[2]=77;
    if(!api_TlsSetValue(g)||!r[0])return 0;
    r[1]=0x100;r[2]=8;r[8]=128;
    if(!api_HeapAlloc(g)||!r[0])return 0;
    U buf=r[0];
    for(W i=0;i<2;i++){
        U p=buf+64*i;
        write_le(g,p+4,index,4);
        write_le(g,r[4]+32,0,8);
        write_le(g,r[4]+40,p+32,8);
        r[1]=0;r[2]=0;r[8]=0x8000;r[9]=p;
        if(!api_CreateThread(g)||!r[0])return 0;
        handles[i]=r[0];
    }
    for(W i=0;i<2;i++){
        U p=buf+64*i;
        r[1]=handles[i];r[2]=3000;r[8]=0;
        if(!(i?api_WaitForSingleObject(g):api_WaitForSingleObjectEx(g))||r[0])return 0;
        if(read_le(g,p,4)!=i+2||read_le(g,p+32,4)!=i+2||
           read_le(g,p+8,8)!=0||read_le(g,p+16,8)!=i+2)return 0;
        if(!api_CloseHandle(g)||!r[0]||!api_WaitForSingleObject(g)||r[0]!=0xffffffffu)return 0;
    }
    r[1]=index;
    if(!api_TlsGetValue(g)||r[0]!=77||!api_TlsFree(g)||!r[0])return 0;
    return api_TlsAlloc(g)&&r[0]==index&&api_TlsGetValue(g)&&!r[0];
}
static int exercise(int threads){
    Guest g;
    Runtime rt;
    B m[ARENA]={0};
    if(!runtime_init(&rt,&g,m,0x8000,worker_aot))return 0;
    int ok=threads?thread_checks(&g):heap_checks(&g);
    runtime_end(&rt);
    return ok;
}
int heap_test(void){return exercise(0);}
int thread_test(void){return exercise(1);}
