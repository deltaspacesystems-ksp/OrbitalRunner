/* Bounded Win64 services. Imported calls see the caller's RSP before CALL. */
#include <pthread.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <stdio.h>
#include <math.h>
#include <sched.h>
#include <sys/resource.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <sys/sysctl.h>
#endif
static int host_service(Guest *,W);
enum { SLOTS=4, STACK=4096, HEAP=32768, ARENA=HEAP+(SLOTS+1)*STACK };
typedef struct { U p,n; W page; } Span;
typedef int (*Entry)(Guest *);
typedef struct {
    Guest g;
    pthread_t thread;
    Entry run;
    W live,closed,done,ok;
} Worker;
typedef struct Runtime {
    pthread_mutex_t lock;
    pthread_cond_t cv;
    Span spans[64];
    Worker workers[SLOTS];
    W tls_used[16], gen[16], stopping;
    U entry;
    Entry run;
    U filter;
} Runtime;

static int runtime_init(Runtime *rt,Guest *g,B *mem,U entry,Entry fn){
    *rt=(Runtime){.entry=entry,.run=fn};
    if(pthread_mutex_init(&rt->lock,0))return 0;
    if(pthread_cond_init(&rt->cv,0)){pthread_mutex_destroy(&rt->lock);return 0;}
    *g=(Guest){.base=0x10000,.mem=mem,.size=ARENA,.budget=100000,.rt=rt,.tid=1,.service=host_service};
    g->r[4]=g->base+HEAP+STACK-72;
    return 1;
}
static void runtime_end(Runtime *rt){
    pthread_mutex_lock(&rt->lock);
    rt->stopping=1;
    pthread_cond_broadcast(&rt->cv);
    pthread_mutex_unlock(&rt->lock);
    for(W i=0;i<SLOTS;i++)if(rt->workers[i].live)pthread_join(rt->workers[i].thread,0);
    pthread_cond_destroy(&rt->cv);
    pthread_mutex_destroy(&rt->lock);
}
static int alloc_span(Guest *g,U n,W page,W clear){
    Runtime *rt=g->rt;
    U align=page?4096:16;
    g->r[0]=0;
    if(!n)n=1;
    if(n>HEAP){g->error=8;return 1;}
    n=(n+align-1)&~(align-1);
    pthread_mutex_lock(&rt->lock);
    U p=g->base;
    Span *slot=0;
    for(W i=0;i<64;i++)if(!rt->spans[i].n){slot=&rt->spans[i];break;}
    while(slot && p+n<=g->base+HEAP){
        U next=p;
        for(W i=0;i<64;i++){
            Span v=rt->spans[i];
            if(v.n && p<v.p+v.n && v.p<p+n){next=(v.p+v.n+align-1)&~(align-1);break;}
        }
        if(next!=p){p=next;continue;}
        *slot=(Span){p,n,page};
        if(clear)memset(g->mem+(p-g->base),0,n);
        g->r[0]=p;
        break;
    }
    pthread_mutex_unlock(&rt->lock);
    if(!g->r[0])g->error=8;
    return 1;
}
static int release_span(Guest *g,U p,W page){
    Runtime *rt=g->rt;
    pthread_mutex_lock(&rt->lock);
    g->r[0]=0;
    for(W i=0;i<64;i++){
        Span *v=&rt->spans[i];
        if(v->n && v->p==p && v->page==page){v->n=0;g->r[0]=1;break;}
    }
    pthread_mutex_unlock(&rt->lock);
    if(!g->r[0])g->error=87;
    return 1;
}
static int win_GetProcessHeap(Guest *g){g->r[0]=0x100;return 1;}
static int win_HeapAlloc(Guest *g){
    if(!g->rt||g->r[1]!=0x100||((W)g->r[2]&~8u))return 0;
    return alloc_span(g,g->r[8],0,g->r[2]&8);
}
static int win_HeapFree(Guest *g){
    if(!g->rt||g->r[1]!=0x100||(W)g->r[2])return 0;
    return release_span(g,g->r[8],0);
}
static int win_VirtualAlloc(Guest *g){
    if(!g->rt||g->r[1]||!g->r[2]||(W)g->r[8]!=0x3000||(W)g->r[9]!=4)return 0;
    return alloc_span(g,g->r[2],1,1);
}
static int win_VirtualFree(Guest *g){
    if(!g->rt||g->r[2]||(W)g->r[8]!=0x8000)return 0;
    return release_span(g,g->r[1],1);
}
static int win_GetCurrentThreadId(Guest *g){g->r[0]=g->tid;return g->tid!=0;}
static int tls_op(Guest *g,W op){
    Runtime *rt=g->rt;
    if(!rt)return 0;
    W i=(W)g->r[1];
    pthread_mutex_lock(&rt->lock);
    g->r[0]=0;
    if(op==0){
        for(i=0;i<16 && rt->tls_used[i];i++){}
        if(i==16){g->r[0]=0xffffffffu;g->error=8;}
        else{rt->tls_used[i]=1;rt->gen[i]++;g->r[0]=i;}
    }else if(i>=16||!rt->tls_used[i])g->error=87;
    else if(op==1){rt->tls_used[i]=0;g->r[0]=1;}
    else if(op==2){g->error=0;if(g->generation[i]==rt->gen[i])g->r[0]=g->tls[i];}
    else{g->tls[i]=g->r[2];g->generation[i]=rt->gen[i];g->r[0]=1;}
    pthread_mutex_unlock(&rt->lock);
    return 1;
}
static int win_TlsAlloc(Guest *g){return tls_op(g,0);}
static int win_TlsFree(Guest *g){return tls_op(g,1);}
static int win_TlsGetValue(Guest *g){return tls_op(g,2);}
static int win_TlsSetValue(Guest *g){return tls_op(g,3);}
static void *worker_main(void *arg){
    Worker *w=arg;
    Runtime *rt=w->g.rt;
    int ok=w->run(&w->g);
    pthread_mutex_lock(&rt->lock);
    w->ok=ok;w->done=1;
    pthread_cond_broadcast(&rt->cv);
    pthread_mutex_unlock(&rt->lock);
    return 0;
}
static int win_CreateThread(Guest *g){
    Runtime *rt=g->rt;
    if(!rt||!rt->run||g->r[1]||g->r[2]||g->r[8]!=rt->entry||!valid(g,g->r[4],48))return 0;
    U ptr=read_le(g,g->r[4]+40,8);
    if(read_le(g,g->r[4]+32,4)||(ptr&&!valid(g,ptr,4)))return 0;
    pthread_mutex_lock(&rt->lock);
    g->r[0]=0;
    for(W i=0;!rt->stopping && i<SLOTS;i++){
        Worker *w=&rt->workers[i];
        if(w->live)continue;
        w->run=rt->run;
        w->g=(Guest){.base=g->base,.size=g->size,.mem=g->mem,.rt=rt,.budget=100000,.tid=i+2,
            .image=g->image,.imageBase=g->imageBase,.imageSize=g->imageSize,.service=g->service,
            .data=g->data,.dataBase=g->dataBase,.dataSize=g->dataSize};
        w->g.r[1]=g->r[9];
        w->g.r[4]=g->base+HEAP+(i+2)*STACK-72;
        if(!pthread_create(&w->thread,0,worker_main,w)){
            w->live=1;g->r[0]=0x200+i;
            if(ptr)write_le(g,ptr,i+2,4);
        }
        break;
    }
    pthread_mutex_unlock(&rt->lock);
    if(!g->r[0])g->error=8;
    return 1;
}
static int thread_handle(Guest *g,W close){
    Runtime *rt=g->rt;
    if(!rt)return 0;
    U i=g->r[1]-0x200;
    W ms=(W)g->r[2];
    pthread_mutex_lock(&rt->lock);
    int ok=1;
    if(i>=SLOTS||!rt->workers[i].live||rt->workers[i].closed){
        g->error=6;g->r[0]=close?0:0xffffffffu;
    }else if(close){rt->workers[i].closed=1;g->r[0]=1;}
    else{
        Worker *w=&rt->workers[i];
        struct timespec t;
        clock_gettime(CLOCK_REALTIME,&t);
        t.tv_nsec+=(long)(ms%1000)*1000000;
        t.tv_sec+=ms/1000+t.tv_nsec/1000000000;
        t.tv_nsec%=1000000000;
        while(!w->done&&ms&&!rt->stopping){
            int rc=ms==0xffffffffu?pthread_cond_wait(&rt->cv,&rt->lock):
                pthread_cond_timedwait(&rt->cv,&rt->lock,&t);
            if(rc==ETIMEDOUT)break;
            if(rc){ok=0;break;}
        }
        g->r[0]=w->done?0:258;
        if(w->done&&!w->ok)ok=0;
    }
    pthread_mutex_unlock(&rt->lock);
    return ok;
}
static int win_CloseHandle(Guest *g){return thread_handle(g,1);}
static int win_WaitForSingleObject(Guest *g){return thread_handle(g,0);}
static int win_WaitForSingleObjectEx(Guest *g){
    return !(W)g->r[8]&&thread_handle(g,0);
}
/* A guest condition variable stores a wake generation, never a pthread pointer. */
static int win_InitializeConditionVariable(Guest *g){
    return !(g->r[1]&7)&&store_guest(g,g->r[1],0,8);
}
static int win_WakeAllConditionVariable(Guest *g){
    U p=g->r[1];Runtime *rt=g->rt;
    if(!rt||(p&7)||!writable(g,p,8))return 0;
    pthread_mutex_lock(&rt->lock);
    U seq;__builtin_memcpy(&seq,writable(g,p,8),8);
    store_guest(g,p,seq+1,8);
    pthread_cond_broadcast(&rt->cv);
    pthread_mutex_unlock(&rt->lock);
    return 1;
}
static int win_SleepConditionVariableCS(Guest *g){
    U p=g->r[1],cs=g->r[2];W ms=(W)g->r[8];
    Runtime *rt=g->rt;
    B *seq=writable(g,p,8),*lock=writable(g,cs,40);
    if(!rt||!seq||!lock||(p&7)||(cs&7)||((U)lock&7))return 0;
    if(__atomic_load_n((U*)(lock+16),__ATOMIC_ACQUIRE)!=g->tid||*(W*)(lock+12)!=1)return 0;
    struct timespec until;
    if(clock_gettime(CLOCK_REALTIME,&until))return 0;
    until.tv_nsec+=(long)(ms%1000)*1000000;
    until.tv_sec+=ms/1000+until.tv_nsec/1000000000;
    until.tv_nsec%=1000000000;
    pthread_mutex_lock(&rt->lock);
    U initial,current;__builtin_memcpy(&initial,seq,8);current=initial;
    g->r[1]=cs;
    int ok=guest_critical(g,4);
    while(ok&&ms&&!rt->stopping&&current==initial){
        int rc=ms==0xffffffffu?pthread_cond_wait(&rt->cv,&rt->lock):
            pthread_cond_timedwait(&rt->cv,&rt->lock,&until);
        __builtin_memcpy(&current,seq,8);
        if(rc==ETIMEDOUT)break;
        if(rc)ok=0;
    }
    pthread_mutex_unlock(&rt->lock);
    int reacquired=guest_critical(g,2);
    g->r[1]=p;g->r[0]=current!=initial;
    if(!g->r[0])g->error=1460;
    return ok&&reacquired;
}
static struct timespec deadline_after(W ms){
    struct timespec t;
    clock_gettime(CLOCK_REALTIME,&t);
    t.tv_nsec+=(long)(ms%1000)*1000000;
    t.tv_sec+=ms/1000+t.tv_nsec/1000000000;
    t.tv_nsec%=1000000000;
    return t;
}
/* Waking every waiter is allowed: callers must tolerate spurious wakeups. */
static int win_WakeConditionVariable(Guest *g){return win_WakeAllConditionVariable(g);}
static int win_SleepConditionVariableSRW(Guest *g){
    U p=g->r[1],srw=g->r[2],result=g->r[0];
    W ms=(W)g->r[8],flags=(W)g->r[9],shared=flags&1;
    Runtime *rt=g->rt;
    B *seq=writable(g,p,8);
    if(!rt||!seq||(p&7)||(flags&~1u))return 0;
    struct timespec until=deadline_after(ms);
    pthread_mutex_lock(&rt->lock);
    U initial,current;__builtin_memcpy(&initial,seq,8);current=initial;
    g->r[1]=srw;
    int ok=guest_srw(g,shared?5:6),released=ok;
    while(ok&&ms&&!rt->stopping&&current==initial){
        int rc=ms==0xffffffffu?pthread_cond_wait(&rt->cv,&rt->lock):
            pthread_cond_timedwait(&rt->cv,&rt->lock,&until);
        __builtin_memcpy(&current,seq,8);
        if(rc==ETIMEDOUT)break;
        if(rc)ok=0;
    }
    pthread_mutex_unlock(&rt->lock);
    if(released&&!guest_srw(g,shared?1:2))ok=0;
    g->r[1]=p;g->r[0]=result;
    if(!ok)return 0;
    g->r[0]=current!=initial;
    if(!g->r[0])g->error=1460;
    return 1;
}
/* sched_yield does not say whether another thread ran, so report FALSE. */
static int win_SwitchToThread(Guest *g){sched_yield();g->r[0]=0;return 1;}
static int win_Sleep(Guest *g){
    W ms=(W)g->r[1];
    Runtime *rt=g->rt;
    if(!rt||ms==0xffffffffu)return 0;
    if(!ms){sched_yield();return 1;}
    struct timespec until=deadline_after(ms);
    pthread_mutex_lock(&rt->lock);
    int rc=0;
    while(!rt->stopping&&!rc)rc=pthread_cond_timedwait(&rt->cv,&rt->lock,&until);
    pthread_mutex_unlock(&rt->lock);
    return !rc||rc==ETIMEDOUT;
}
/* Guest faults stop the module. The filter is recorded, never called. */
static int win_SetUnhandledExceptionFilter(Guest *g){
    Runtime *rt=g->rt;
    if(!rt)return 0;
    pthread_mutex_lock(&rt->lock);
    U old=rt->filter;rt->filter=g->r[1];
    pthread_mutex_unlock(&rt->lock);
    g->r[0]=old;return 1;
}
static int host_memory(U *total,U *available){
    U page=(U)sysconf(_SC_PAGESIZE);
#ifdef __APPLE__
    size_t n=sizeof *total;
    vm_statistics64_data_t vm;
    mach_msg_type_number_t count=HOST_VM_INFO64_COUNT;
    mach_port_t host=mach_host_self();
    if(sysctlbyname("hw.memsize",total,&n,0,0)||
       host_statistics64(host,HOST_VM_INFO64,(host_info64_t)&vm,&count)!=KERN_SUCCESS)return 0;
    mach_port_deallocate(mach_task_self(),host);
    *available=((U)vm.free_count+vm.inactive_count)*page;
#else
    *total=(U)sysconf(_SC_PHYS_PAGES)*page;
    *available=(U)sysconf(_SC_AVPHYS_PAGES)*page;
#endif
    if(*available>*total)*available=*total;
    return *total!=0;
}
/* iOS has no page file. Virtual totals describe the guest address space. */
static int win_GlobalMemoryStatusEx(Guest *g){
    U p=g->r[1],total,available,used=0;
    Runtime *rt=g->rt;
    if(!rt||!writable(g,p,64))return 0;
    if(read_le(g,p,4)!=64){g->error=87;g->r[0]=0;return 1;}
    if(!host_memory(&total,&available))return 0;
    pthread_mutex_lock(&rt->lock);
    for(W i=0;i<64;i++)used+=rt->spans[i].n;
    pthread_mutex_unlock(&rt->lock);
    store_guest(g,p+4,(total-available)*100/total,4);
    store_guest(g,p+8,total,8);store_guest(g,p+16,available,8);
    store_guest(g,p+24,total,8);store_guest(g,p+32,available,8);
    store_guest(g,p+40,g->size,8);store_guest(g,p+48,g->size>used?g->size-used:0,8);
    store_guest(g,p+56,0,8);
    g->r[0]=1;return 1;
}
/* Host libm results can differ from UCRT in the last bits. Domain errors and
   overflow need errno, so they stop the module. */
static int host_math(Guest *g,float (*one)(float),float (*two)(float,float)){
    float x,y=0,v;
    memcpy(&x,&g->v[0][0],4);
    if(two)memcpy(&y,&g->v[1][0],4);
    if(!__builtin_isfinite(x)||!__builtin_isfinite(y))return 0;
    v=two?two(x,y):one(x);
    if(!__builtin_isfinite(v))return 0;
    memcpy(&g->v[0][0],&v,4);return 1;
}
#define HOST_UNARY(fn) static int win_##fn(Guest *g){return host_math(g,fn,0);}
HOST_UNARY(logf)
HOST_UNARY(expf)
HOST_UNARY(sinf)
HOST_UNARY(cosf)
HOST_UNARY(tanf)
HOST_UNARY(acosf)
HOST_UNARY(atanf)
#undef HOST_UNARY
static int win_powf(Guest *g){return host_math(g,0,powf);}
/* Without a debugger or a registered filter Windows asks the caller to run its
   handler. A registered filter would need a guest callback, so it stops. */
static int win_UnhandledExceptionFilter(Guest *g){
    Runtime *rt=g->rt;
    if(!rt||!readable(g,g->r[1],16))return 0;
    pthread_mutex_lock(&rt->lock);
    U filter=rt->filter;
    pthread_mutex_unlock(&rt->lock);
    if(filter)return 0;
    g->r[0]=1;return 1;
}
/* Processor identity agrees with guest_cpuid: AMD64, family 6, model 0. */
static int win_GetSystemInfo(Guest *g){
    U p=g->r[1];
    long n=sysconf(_SC_NPROCESSORS_ONLN);
    if(n<1||!writable(g,p,48))return 0;
    if(n>64)n=64;
    store_guest(g,p,9,4);store_guest(g,p+4,4096,4);
    store_guest(g,p+8,0x10000,8);store_guest(g,p+16,0x7ffffffeffffULL,8);
    store_guest(g,p+24,n==64?~0ULL:(1ULL<<n)-1,8);
    store_guest(g,p+32,(U)n,4);store_guest(g,p+36,8664,4);
    store_guest(g,p+40,65536,4);store_guest(g,p+44,6,2);store_guest(g,p+46,0,2);
    return 1;
}
static int host_usage(U *resident,U *peak,U *committed){
    struct rusage use;
    if(getrusage(RUSAGE_SELF,&use))return 0;
#ifdef __APPLE__
    task_vm_info_data_t vm;
    mach_msg_type_number_t count=TASK_VM_INFO_COUNT;
    if(task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&vm,&count)!=KERN_SUCCESS)return 0;
    *resident=vm.resident_size;*committed=vm.phys_footprint;*peak=(U)use.ru_maxrss;
#else
    unsigned long total,rss,shared;
    FILE *f=fopen("/proc/self/statm","r");
    if(!f)return 0;
    int ok=fscanf(f,"%lu %lu %lu",&total,&rss,&shared)==3;
    fclose(f);
    if(!ok)return 0;
    U page=(U)sysconf(_SC_PAGESIZE);
    *resident=rss*page;*committed=(rss-shared)*page;*peak=(U)use.ru_maxrss*1024;
#endif
    if(*peak<*resident)*peak=*resident;
    return 1;
}
/* Real figures for the host process. Kernel pool quotas do not exist here. */
static int win_K32GetProcessMemoryInfo(Guest *g){
    U p=g->r[2],resident,peak,committed;
    W n=(W)g->r[8];
    struct rusage use;
    if(g->r[1]!=~0ULL)return 0;
    if(n<72){g->error=122;g->r[0]=0;return 1;}
    if((n!=72&&n!=80)||!writable(g,p,n)||!host_usage(&resident,&peak,&committed)||getrusage(RUSAGE_SELF,&use))return 0;
    for(W i=0;i<n;i+=8)store_guest(g,p+i,0,8);
    store_guest(g,p,n,4);store_guest(g,p+4,(U)(use.ru_minflt+use.ru_majflt),4);
    store_guest(g,p+8,peak,8);store_guest(g,p+16,resident,8);
    store_guest(g,p+56,committed,8);store_guest(g,p+64,committed>peak?committed:peak,8);
    if(n==80)store_guest(g,p+72,committed,8);
    g->r[0]=1;return 1;
}
static int win_CoTaskMemAlloc(Guest *g){return g->rt&&alloc_span(g,g->r[1],0,0);}
static int win_CoTaskMemFree(Guest *g){
    if(!g->r[1])return 1;
    if(!g->rt)return 0;
    U result=g->r[0];
    int ok=release_span(g,g->r[1],0)&&g->r[0];
    g->r[0]=result;return ok;
}
