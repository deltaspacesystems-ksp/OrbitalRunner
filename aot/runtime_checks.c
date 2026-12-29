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
static int module_services(Guest *g){
    U p=g->base,*r=g->r,sp=r[4];
    r[1]=p;
    if(!run_module(g,0xf000)||read_le(g,p,8)<=116444736000000000ULL)return 0;
    if(!run_module(g,0xf010))return 0;
    U before=read_le(g,p,8);
    if(!run_module(g,0xf010)||read_le(g,p,8)<before)return 0;
    if(!run_module(g,0xf020)||read_le(g,p,8)!=1000000000ULL)return 0;
    if(!run_module(g,0xf030)||r[0]!=(W)getpid())return 0;
    if(!run_module(g,0xf040)||r[0]!=g->tid)return 0;
    if(!run_module(g,0xf050)||r[0]>=16)return 0;
    r[1]=r[0];r[2]=345;
    if(!run_module(g,0xf060)||!r[0]||!run_module(g,0xf070)||r[0]!=345)return 0;
    if(!run_module(g,0xf080)||!r[0])return 0;
    r[1]=p;
    if(!run_module(g,0xf090)||read_le(g,p,8)||read_le(g,p+8,8))return 0;
    r[1]=77;
    if(!run_module(g,0xf0a0)||!run_module(g,0xf0b0)||r[0]!=77)return 0;
    B data[4]={1,2,3,4};
    g->image=data;g->imageBase=0x500000;g->imageSize=4;
    r[1]=p;r[2]=g->imageBase;r[8]=4;
    int ok=run_module(g,0xf0c0)&&read_le(g,p,4)==0x04030201;
    g->image=0;g->imageSize=0;
    r[1]=g->base+g->size-4;
    return ok&&!run_module(g,0xf000)&&r[4]==sp&&g->imported;
}
static int critical_checks(Guest *g){
    U *r=g->r,cs=g->base,cv=cs+48;
    r[1]=cs;r[2]=16;r[8]=0;
    if(!guest_critical(g,1)||!r[0]||!guest_critical(g,2)||!guest_critical(g,3)||!r[0])return 0;
    if(!guest_critical(g,4)||guest_critical(g,5))return 0;
    Guest second=*g;second.tid++;
    if(!guest_critical(&second,3)||second.r[0]||guest_critical(&second,4))return 0;
    r[1]=cv;r[2]=cs;r[8]=0;
    if(!win_InitializeConditionVariable(g)||!win_SleepConditionVariableCS(g)||r[0]||g->error!=1460)return 0;
    if(!win_WakeAllConditionVariable(g)||read_le(g,cv,8)!=1)return 0;
    r[1]=cs;
    return guest_critical(g,4)&&guest_critical(g,5);
}
/* A second context waits on an SRW lock while this one changes and wakes it. */
static void *srw_waiter(void *arg){
    Guest *g=arg;
    U lock=g->base,cv=lock+8,ready=lock+16;
    g->r[1]=lock;
    if(!guest_srw(g,2))return 0;
    write_le(g,ready,1,4);
    while(read_le(g,ready,4)!=2){
        g->r[1]=cv;g->r[2]=lock;g->r[8]=5000;g->r[9]=0;
        if(!win_SleepConditionVariableSRW(g)||!g->r[0])return 0;
    }
    write_le(g,ready,3,4);
    g->r[1]=lock;
    return guest_srw(g,6)?arg:0;
}
static int wait_checks(Guest *g){
    U *r=g->r,lock=g->base,cv=lock+8;
    write_le(g,lock,0,8);write_le(g,cv,0,8);write_le(g,lock+16,0,8);
    r[1]=lock;if(!guest_srw(g,1))return 0;
    r[1]=cv;r[2]=lock;r[8]=1;r[9]=1;
    if(!win_SleepConditionVariableSRW(g)||r[0]||g->error!=1460||read_le(g,lock,8)!=1)return 0;
    r[9]=0;if(win_SleepConditionVariableSRW(g))return 0;
    r[1]=lock;if(!guest_srw(g,5))return 0;
    r[1]=cv;if(win_SleepConditionVariableSRW(g))return 0;
    Guest other=*g;other.tid=77;other.budget=~0ULL;
    pthread_t t;void *done=0;
    if(pthread_create(&t,0,srw_waiter,&other))return 0;
    U budget=g->budget;g->budget=~0ULL;
    int ok=1;
    for(int k=0;ok;k++){
        r[1]=lock;ok=guest_srw(g,2);
        W state=(W)read_le(g,lock+16,4);
        if(state==1){write_le(g,lock+16,2,4);r[1]=cv;ok=ok&&win_WakeConditionVariable(g);}
        r[1]=lock;ok=guest_srw(g,6)&&ok;
        if(state==1)break;
        r[1]=1;ok=ok&&win_Sleep(g)&&k<5000;
    }
    pthread_join(t,&done);
    g->budget=budget;
    if(!ok||!done||read_le(g,lock+16,4)!=3||read_le(g,lock,8))return 0;
    r[1]=0x8000;
    if(!win_SetUnhandledExceptionFilter(g)||r[0])return 0;
    r[1]=0;
    if(!win_SetUnhandledExceptionFilter(g)||r[0]!=0x8000||!win_SwitchToThread(g))return 0;
    r[1]=lock;write_le(g,lock,64,4);
    if(!win_GlobalMemoryStatusEx(g)||!r[0]||read_le(g,lock+4,4)>100||!read_le(g,lock+8,8)||
       read_le(g,lock+16,8)>read_le(g,lock+8,8))return 0;
    write_le(g,lock,60,4);
    if(!win_GlobalMemoryStatusEx(g)||r[0]||g->error!=87)return 0;
    float v=1;memcpy(&g->v[0][0],&v,4);
    if(!win_logf(g))return 0;
    memcpy(&v,&g->v[0][0],4);
    if(v!=0)return 0;
    v=-1;memcpy(&g->v[0][0],&v,4);
    if(win_logf(g))return 0;
    v=3;memcpy(&g->v[0][0],&v,4);v=2;memcpy(&g->v[1][0],&v,4);
    if(!win_powf(g))return 0;
    memcpy(&v,&g->v[0][0],4);
    memset(g->mem,0,64);
    return v==9;
}
static int system_checks(Guest *g){
    U *r=g->r,p=g->base+16;
    r[1]=p;if(!win_GetSystemInfo(g)||read_le(g,p,2)!=9||read_le(g,p+4,4)!=4096||!read_le(g,p+32,4))return 0;
    r[1]=~0ULL;r[2]=p;r[8]=80;
    if(!win_K32GetProcessMemoryInfo(g)||r[0]!=1||read_le(g,p,4)!=80||!read_le(g,p+16,8)||
       read_le(g,p+8,8)<read_le(g,p+16,8)||read_le(g,p+72,8)!=read_le(g,p+56,8))return 0;
    r[8]=71;if(!win_K32GetProcessMemoryInfo(g)||r[0]||g->error!=122)return 0;
    r[1]=5;r[8]=72;if(win_K32GetProcessMemoryInfo(g))return 0;
    r[1]=p;if(!win_UnhandledExceptionFilter(g)||r[0]!=1)return 0;
    g->rt->filter=1;if(win_UnhandledExceptionFilter(g))return 0;
    g->rt->filter=0;
    memset(g->mem,0,256);
    r[1]=100;if(!win_CoTaskMemAlloc(g)||!r[0])return 0;
    r[1]=r[0];if(!win_CoTaskMemFree(g)||win_CoTaskMemFree(g))return 0;
    r[1]=0;if(!win_CoTaskMemFree(g))return 0;
    /* Synthetic PE32+ with three entries, the last one an indirect entry. */
    B image[1024]={0};
    W table[]={0x200,0x240,0x300,0x240,0x250,0x310,0x280,0x290,0x3c1};
    image[60]=64;image[64]='P';image[65]='E';image[88]=0x0b;image[89]=2;
    W where[2]={0x1c0,36};
    memcpy(image+64+160,where,8);memcpy(image+0x1c0,table,36);
    Guest q=*g;
    q.data=0;q.dataSize=0;q.image=image;q.imageBase=0x7000000;q.imageSize=sizeof image;
    const U want[][3]={{0x7000200,0x7000000,0x70001c0},{0x700023f,0x7000000,0x70001c0},{0x7000240,0x7000000,0x70001cc},
        {0x7000250,0x7000000,0},{0x70001ff,0x7000000,0},{0x7000285,0x7000000,0x70003c0},{0x6ffffff,0,0},{0x7000400,0,0}};
    for(W i=0;i<8;i++){
        q.r[1]=want[i][0];q.r[2]=p;q.r[8]=0;write_le(&q,p,77,8);
        if(!win_RtlLookupFunctionEntry(&q)||read_le(&q,p,8)!=want[i][1]||q.r[0]!=want[i][2])return 0;
    }
    image[64]=0;q.r[1]=0x7000200;q.r[2]=p;if(win_RtlLookupFunctionEntry(&q))return 0;
    q=*g;q.r[1]=5;q.r[2]=9;if(win_TerminateProcess(&q)||q.exited)return 0;
    q.r[1]=~0ULL;if(win_TerminateProcess(&q)||!q.exited||q.terminated!=9)return 0;
    /* en-US answers, including the size query and a short buffer. */
    r[1]=p;r[2]=85;if(!win_GetUserDefaultLocaleName(g)||r[0]!=6||!guest_equals(g,p,"en-us",1))return 0;
    r[2]=5;g->error=0;if(!win_GetUserDefaultLocaleName(g)||r[0]||g->error!=122)return 0;
    r[1]=0;r[2]=0x5a;r[8]=p;r[9]=0;if(!win_GetLocaleInfoEx(g)||r[0]!=3)return 0;
    r[9]=9;if(!win_GetLocaleInfoEx(g)||r[0]!=3||!guest_equals(g,p,"us",1))return 0;
    r[2]=0xe;if(win_GetLocaleInfoEx(g))return 0;
    write_le(g,p+100,0,4);r[1]=8;r[2]=p+104;r[8]=0;r[9]=p+100;
    if(!win_GetUserPreferredUILanguages(g)||!r[0]||read_le(g,p+100,4)!=7||read_le(g,p+104,4)!=1)return 0;
    r[8]=p;if(!win_GetUserPreferredUILanguages(g)||!r[0]||read_le(g,p+10,4))return 0;
    memset(g->mem,0,256);
    return win_GetACP(g)&&r[0]==1252;
}
static int exercise(int threads){
    Guest g;
    Runtime rt;
    B m[ARENA]={0};
    if(!runtime_init(&rt,&g,m,0x8000,worker_aot))return 0;
    int ok=threads?thread_checks(&g):(module_services(&g)&&critical_checks(&g)&&wait_checks(&g)&&system_checks(&g)&&heap_checks(&g));
    runtime_end(&rt);
    return ok;
}
int heap_test(void){return exercise(0);}
int thread_test(void){return exercise(1);}
