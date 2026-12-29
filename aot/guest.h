/* Private guest address space, one context per guest thread. */
typedef unsigned char B;
typedef unsigned int W;
typedef unsigned long long U;
typedef W V __attribute__((vector_size(16)));
typedef float F __attribute__((vector_size(16)));
enum { CRT_SLOTS=512 };
typedef struct {
    U storage,table[4],argv,env;
    W used[4],argc;
    U heap,heapSize,alloc[CRT_SLOTS],length[CRT_SLOTS];
} ModuleCRT;
typedef struct Guest {
    U r[16];
    V v[16][2];
    U base, size, budget;
    W z,s,c,o,error,imported;
    B *mem;
    const B *image;
    U imageBase, imageSize;
    struct Runtime *rt;
    W tid;
    U tls[16];
    W generation[16];
    void *graphics;
    struct Datagram *net;
    int (*service)(struct Guest *,W);
    B *data;
    U dataBase,dataSize;
    U teb;
    W staticTls,disableThreadCalls;
    ModuleCRT *crt;
    W moduleRefs,pinned;
    U modulePath;
    W errorMode;
    struct Guest *dependency;
    struct WindowState *window;
    W terminated,exited;
    U commandLine;
} Guest;

/* Conservative virtual x64 CPU. No AVX, XSAVE or host-specific extensions. */
static int guest_cpuid(Guest *g){
    W leaf=(W)g->r[0];
    g->r[0]=g->r[1]=g->r[2]=g->r[3]=0;
    if(leaf==0){
        g->r[0]=1;g->r[3]=0x696e6547;g->r[2]=0x49656e69;g->r[1]=0x6c65746e;
    }else if(leaf==1){
        g->r[0]=0x600;g->r[3]=1u<<16;
        g->r[2]=(1u<<8)|(1u<<15)|(1u<<24)|(1u<<25)|(1u<<26);
    }else if(leaf==0x80000000u)g->r[0]=0x80000001u;
    else if(leaf==0x80000001u)g->r[2]=1u<<29;
    return 1;
}
static int win_IsProcessorFeaturePresent(Guest *g){
    W feature=(W)g->r[1];
    g->r[0]=feature==2||feature==6||feature==10;
    return 1;
}
static int win_DisableThreadLibraryCalls(Guest *g){
    if(!g->image||g->r[1]!=g->imageBase||g->staticTls){
        g->error=87;g->r[0]=0;
    }else g->r[0]=g->disableThreadCalls=1;
    return 1;
}

static int valid(Guest *g,U p,U n) {
    return p>=g->base && p-g->base<=g->size && n<=g->size-(p-g->base);
}
static __attribute__((always_inline)) B *writable(Guest *g,U p,U n) {
    if(valid(g,p,n))return g->mem+(p-g->base);
    for(;g;g=g->dependency){
        U off=p-g->dataBase;
        if(g->data && p>=g->dataBase && off<=g->dataSize && n<=g->dataSize-off)
            return g->data+off;
    }
    return 0;
}
static __attribute__((always_inline)) const B *readable(Guest *g,U p,U n) {
    B *rw=writable(g,p,n);
    if(rw)return rw;
    for(;g;g=g->dependency){
        if(g->data && (p<g->dataBase?n>g->dataBase-p:p-g->dataBase<g->dataSize))return 0;
        U off=p-g->imageBase;
        if(g->image && p>=g->imageBase && off<=g->imageSize && n<=g->imageSize-off)
            return g->image+off;
    }
    return 0;
}
static U read_le(Guest *g,U p,W n) {
    U x=0;
    for(W i=0;i<n;i++) x|=(U)g->mem[p-g->base+i]<<(8*i);
    return x;
}
static void write_le(Guest *g,U p,U x,W n) {
    for(W i=0;i<n;i++) g->mem[p-g->base+i]=(B)(x>>(8*i));
}
static int store_guest(Guest *g,U p,U x,W n){
    B *dst=writable(g,p,n);
    if(!dst)return 0;
    for(W i=0;i<n;i++)dst[i]=(B)(x>>(8*i));
    return 1;
}
/* The loader reserves 4 x 256 callback slots and a separate empty environment. */
static int crt_table(Guest *g,U table,W create){
    ModuleCRT *crt=g->crt;
    if(!crt||!valid(g,crt->storage,8192))return -1;
    if(!table)return 0;
    if(!writable(g,table,24))return -1;
    for(int i=1;i<4;i++)if(crt->table[i]==table)return i;
    if(create)for(int i=1;i<4;i++)if(!crt->table[i]){
        crt->table[i]=table;
        for(W j=0;j<3;j++)store_guest(g,table+8*j,0,8);
        return i;
    }
    return -1;
}
static int crt_register(Guest *g,U table,U target){
    int i=crt_table(g,table,0);
    if(i<0||!target)return 0;
    ModuleCRT *crt=g->crt;
    if(crt->used[i]==256){g->r[0]=0xffffffffu;return 1;}
    U first=crt->storage+2048*i;
    write_le(g,first+8*crt->used[i]++,target,8);
    if(table){
        store_guest(g,table,first,8);
        store_guest(g,table+8,first+8*crt->used[i],8);
        store_guest(g,table+16,first+2048,8);
    }
    g->r[0]=0;return 1;
}
static int win__initialize_onexit_table(Guest *g){
    if(!g->r[1]||crt_table(g,g->r[1],1)<0)return 0;
    g->r[0]=0;return 1;
}
static int win__register_onexit_function(Guest *g){
    return g->r[1]&&crt_register(g,g->r[1],g->r[2]);
}
static int win__crt_atexit(Guest *g){return crt_register(g,0,g->r[1]);}
static int win__configure_narrow_argv(Guest *g){
    if(!g->crt)return 0;
    if((W)g->r[1]==0){g->crt->argc=0;g->r[0]=0;return 1;}
    if((W)g->r[1]>2||!g->crt->argv||!valid(g,g->crt->argv,16))return 0;
    U s=read_le(g,g->crt->argv,8);
    if(!valid(g,s,1)||read_le(g,g->crt->argv+8,8))return 0;
    g->crt->argc=1;g->r[0]=0;return 1;
}
static int win__initialize_narrow_environment(Guest *g){
    if(!g->crt||!g->crt->env||!valid(g,g->crt->env,8))return 0;
    write_le(g,g->crt->env,0,8);g->r[0]=0;return 1;
}
static int win_SetLastError(Guest *g){g->error=(W)g->r[1];return 1;}
static int win_GetLastError(Guest *g){g->r[0]=g->error;return 1;}
/* Win64 recursive critical section. No host pointers in guest memory.
   A contended blocking enter stops at the execution budget. */
static int guest_critical(Guest *g,W op){
    U p=g->r[1];
    B *cs=writable(g,p,40);
    if(!cs||(p&7)||((U)cs&7)||!g->tid)return 0;
    U *owner=(U*)(cs+16);
    W *depth=(W*)(cs+12);
    if(op<2){
        if(op==1&&((W)g->r[8]&~0x01000000u))return 0;
        store_guest(g,p,~0ULL,8);store_guest(g,p+8,0xffffffffu,8);
        store_guest(g,p+16,0,8);store_guest(g,p+24,0,8);
        store_guest(g,p+32,op?(W)g->r[2]:0,8);
        if(op)g->r[0]=1;
        return 1;
    }
    if(op==5){
        if(__atomic_load_n(owner,__ATOMIC_ACQUIRE))return 0;
        for(W i=0;i<40;i++)cs[i]=0;
        return 1;
    }
    if(op==4){
        if(__atomic_load_n(owner,__ATOMIC_ACQUIRE)!=g->tid||!*depth)return 0;
        if(!--*depth){
            store_guest(g,p+8,0xffffffffu,4);
            __atomic_store_n(owner,0,__ATOMIC_RELEASE);
        }
        return 1;
    }
    for(;;){
        U expected=0;
        if(__atomic_compare_exchange_n(owner,&expected,g->tid,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED)){
            *depth=1;store_guest(g,p+8,0xfffffffeu,4);break;
        }
        if(expected==g->tid){
            if(*depth==0xffffffffu)return 0;
            (*depth)++;break;
        }
        if(op==3){g->r[0]=0;return 1;}
        if(!g->budget)return 0;
        g->budget--;
    }
    if(op==3)g->r[0]=1;
    return 1;
}
static int win_InitializeSListHead(Guest *g){
    U p=g->r[1];
    if((p&15)||!writable(g,p,16))return 0;
    return store_guest(g,p,0,8)&&store_guest(g,p+8,0,8);
}
/* No RTTI allocations to release for an empty aligned SLIST. A live list
   requires the matching CRT allocator and must not be discarded. */
static int win___std_type_info_destroy_list(Guest *g){
    U p=g->r[1];
    const B *head=readable(g,p,16);
    if(!head||(p&15))return 0;
    for(W i=0;i<16;i++)if(head[i])return 0;
    return 1;
}
/* MSVC exception_ptr uses two Win64 pointers. Live exception payloads
   require ownership and unwinding support, so only accept empty objects. */
static int exception_empty(Guest *g,U p){
    const B *src=readable(g,p,16);
    if(!src)return 0;
    for(W i=0;i<16;i++)if(src[i])return 0;
    return 1;
}
static int win_exception_create(Guest *g){
    U p=g->r[1];
    return writable(g,p,16)&&store_guest(g,p,0,8)&&store_guest(g,p+8,0,8);
}
static int win_exception_destroy(Guest *g){return exception_empty(g,g->r[1]);}
static int win_exception_copy(Guest *g){return exception_empty(g,g->r[2])&&win_exception_create(g);}
static int win_exception_bool(Guest *g){
    if(!exception_empty(g,g->r[1]))return 0;
    g->r[0]=0;return 1;
}
static B ascii_lower(B c){return c>='A'&&c<='Z'?c+32:c;}
static U guest_kernel(Guest *g){
    return g->imageBase+((g->imageSize+65535)&~65535ULL)+0x1000000;
}
static int guest_equals(Guest *g,U p,const char *name,int wide){
    for(U i=0;;i++){
        const B *s=readable(g,p+i*(wide?2:1),wide?2:1);
        if(!s)return 0;
        if(wide?(s[1]||ascii_lower(*s)!=(B)name[i]):*s!=(B)name[i])return 0;
        if(!*s)return 1;
    }
}
static int win_GetModuleHandleW(Guest *g){
    if(!g->image||!g->r[1])return 0;
    if(guest_equals(g,g->r[1],"kernel32.dll",1)||guest_equals(g,g->r[1],"kernel32",1))
        g->r[0]=guest_kernel(g);
    else {g->r[0]=0;g->error=126;}
    return 1;
}
static int win_GetProcAddress(Guest *g){
    U k=guest_kernel(g),p=g->r[2];
    if(g->r[1]!=k||p<=65535)return 0;
    if(guest_equals(g,p,"InitializeConditionVariable",0))g->r[0]=k+16;
    else if(guest_equals(g,p,"SleepConditionVariableCS",0))g->r[0]=k+32;
    else if(guest_equals(g,p,"WakeAllConditionVariable",0))g->r[0]=k+48;
    else {g->r[0]=0;g->error=127;}
    return 1;
}
static int module_name_matches(Guest *g,U name){
    if(!name||!g->modulePath)return -1;
    U tail=g->modulePath;
    int full=0;
    for(U i=0;;i++){
        const B *p=readable(g,name+i,1);
        if(!p||i>32767)return -1;
        if(*p=='\\'||*p=='/')full=1;
        if(!*p)break;
    }
    if(!full)for(U at=g->modulePath;;at++){
        const B *p=readable(g,at,1);if(!p)return -1;
        if(*p=='\\'||*p=='/')tail=at+1;
        if(!*p)break;
    }
    for(U i=0;;i++){
        const B *a=readable(g,name+i,1),*b=readable(g,tail+i,1);
        if(!a||!b)return -1;
        if(ascii_lower(*a)!=ascii_lower(*b))return 0;
        if(!*a)return 1;
    }
}
static int win_GetModuleHandleExA(Guest *g){
    W flags=(W)g->r[1];
    U address=g->r[2],out=g->r[8];
    if(!g->image||(flags&~7u)||(flags&3)==3||!writable(g,out,8))return 0;
    int match=flags&4?(address>=g->imageBase&&address-g->imageBase<g->imageSize):module_name_matches(g,address);
    if(match<0)return 0;
    if(!match){g->r[0]=0;g->error=126;return store_guest(g,out,0,8);}
    if(flags&1)g->pinned=1;
    else if(!(flags&2)){
        if(g->moduleRefs==~0u)return 0;
        g->moduleRefs++;
    }
    g->r[0]=1;return store_guest(g,out,g->imageBase,8);
}
static int win_FreeLibrary(Guest *g){
    if(!g->image||g->r[1]!=g->imageBase||(!g->moduleRefs&&!g->pinned))return 0;
    if(g->moduleRefs)g->moduleRefs--;
    g->r[0]=1;return 1;
}
/* Single-image loader. Never load a native host library for a guest path. */
static int win_LoadLibraryA(Guest *g){
    if(!g->image)return 0;
    int match=module_name_matches(g,g->r[1]);
    if(match<0)return 0;
    if(!match){g->r[0]=0;g->error=126;return 1;}
    if(g->moduleRefs==~0u)return 0;
    g->moduleRefs++;g->r[0]=g->imageBase;return 1;
}
static int win_SetErrorMode(Guest *g){
    W old=g->errorMode;g->errorMode=(W)g->r[1]|(old&4u);g->r[0]=old;return 1;
}
static int win_GetModuleFileNameA(Guest *g){
    if(!g->modulePath||g->r[1]!=g->imageBase)return 0;
    W capacity=(W)g->r[8];
    if(!capacity){g->r[0]=0;g->error=122;return 1;}
    B *dst=writable(g,g->r[2],capacity);
    if(!dst)return 0;
    for(W i=0;i<capacity;i++){
        const B *p=readable(g,g->modulePath+i,1);
        if(!p)return 0;
        if(!*p){dst[i]=0;g->r[0]=i;return 1;}
        dst[i]=*p;
    }
    dst[capacity-1]=0;g->r[0]=capacity;g->error=122;return 1;
}
static int guest_strn(Guest *g,int append){
    U d=g->r[1],s=g->r[2],n=g->r[8],k=0;
    if(append)for(;;){
        const B *p=readable(g,d+k,1);if(!p)return 0;
        if(!*p)break;
        k++;
    }
    int ended=0;
    for(U i=0;i<n;i++){
        B c=0;
        if(!ended){
            const B *p=readable(g,s+i,1);if(!p)return 0;
            c=*p;ended=!c;
        }
        if(append&&ended)break;
        if(!store_guest(g,d+k++,c,1))return 0;
    }
    if(append&&!store_guest(g,d+k,0,1))return 0;
    g->r[0]=d;return 1;
}
static int win_strrchr(Guest *g){
    U at=g->r[1],found=0;
    for(;;){
        const B *p=readable(g,at,1);if(!p)return 0;
        if(*p==(B)g->r[2])found=at;
        if(!*p){g->r[0]=found;return 1;}
        at++;
    }
}
/* Loader-owned guest CRT arena. Only guest addresses are returned. */
static int crt_heap(Guest *g,int release){
    ModuleCRT *c=g->crt;
    if(!c||!c->heapSize||!valid(g,c->heap,c->heapSize)||(c->heap&15))return 0;
    U arg=g->r[1];
    if(release){
        if(!arg)return 1;
        for(W i=0;i<CRT_SLOTS;i++)if(c->length[i]&&c->alloc[i]==arg){
            c->length[i]=0;return 1;
        }
        return 0;
    }
    g->r[0]=0;
    if(arg>c->heapSize||arg>~15ULL)return 1;
    U n=arg?(arg+15)&~15ULL:16,p=0;
    W slot=0;
    while(slot<CRT_SLOTS&&c->length[slot])slot++;
    while(slot<CRT_SLOTS&&p<=c->heapSize&&n<=c->heapSize-p){
        U next=p;
        for(W j=0;j<CRT_SLOTS;j++)if(c->length[j]){
            U a=c->alloc[j]-c->heap,end=a+c->length[j];
            if(p<end&&a<p+n){next=end;break;}
        }
        if(next!=p){p=next;continue;}
        c->length[slot]=n;c->alloc[slot]=c->heap+p;
        g->r[0]=c->alloc[slot];break;
    }
    return 1;
}
static int win_memmove(Guest *g){
    U d=g->r[1],s=g->r[2],n=g->r[8];
    if(!n){g->r[0]=d;return 1;}
    const B *src=readable(g,s,n);
    B *m=writable(g,d,n);
    if(!m||!src) return 0;
    if(d>s){ for(U i=n;i;i--) m[i-1]=src[i-1]; }
    else { for(U i=0;i<n;i++) m[i]=src[i]; }
    g->r[0]=d;return 1;
}
static int win_memcpy(Guest *g){return win_memmove(g);}
static int win_memset(Guest *g){
    U d=g->r[1],n=g->r[8];
    B *dst=writable(g,d,n);
    if(n&&!dst) return 0;
    for(U i=0;i<n;i++) dst[i]=(B)g->r[2];
    g->r[0]=d;return 1;
}
static int win_memcmp(Guest *g){
    U a=g->r[1],b=g->r[2],n=g->r[8];
    if(!n){g->r[0]=0;return 1;}
    const B *left=readable(g,a,n),*right=readable(g,b,n);
    if(!left||!right) return 0;
    for(U i=0;i<n;i++){
        int diff=left[i]-right[i];
        if(diff){g->r[0]=(W)diff;return 1;}
    }
    g->r[0]=0;return 1;
}
static int win_strlen(Guest *g){
    U a=g->r[1];
    for(U i=0;a+i>=a;i++){
        const B *src=readable(g,a+i,1);
        if(!src)return 0;
        if(!*src){g->r[0]=i;return 1;}
    }
    return 0;
}
