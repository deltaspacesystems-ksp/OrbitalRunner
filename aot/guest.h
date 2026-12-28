/* Private guest address space, one context per guest thread. */
typedef unsigned char B;
typedef unsigned int W;
typedef unsigned long long U;
typedef W V __attribute__((vector_size(16)));
typedef float F __attribute__((vector_size(16)));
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
} Guest;

static int valid(Guest *g,U p,U n) {
    return p>=g->base && p-g->base<=g->size && n<=g->size-(p-g->base);
}
static __attribute__((always_inline)) B *writable(Guest *g,U p,U n) {
    if(valid(g,p,n))return g->mem+(p-g->base);
    U off=p-g->dataBase;
    if(g->data && p>=g->dataBase && off<=g->dataSize && n<=g->dataSize-off)
        return g->data+off;
    return 0;
}
static __attribute__((always_inline)) const B *readable(Guest *g,U p,U n) {
    B *rw=writable(g,p,n);
    if(rw)return rw;
    if(g->data && (p<g->dataBase?n>g->dataBase-p:p-g->dataBase<g->dataSize))return 0;
    U off=p-g->imageBase;
    if(g->image && p>=g->imageBase && off<=g->imageSize && n<=g->imageSize-off)
        return g->image+off;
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
static int win_SetLastError(Guest *g){g->error=(W)g->r[1];return 1;}
static int win_GetLastError(Guest *g){g->r[0]=g->error;return 1;}
static int win_InitializeSListHead(Guest *g){
    U p=g->r[1];
    if((p&15)||!writable(g,p,16))return 0;
    return store_guest(g,p,0,8)&&store_guest(g,p+8,0,8);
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
    const B *src=readable(g,a,1);
    if(!src)return 0;
    U size=valid(g,a,1)?g->size-(a-g->base):writable(g,a,1)?g->dataSize-(a-g->dataBase):g->imageSize-(a-g->imageBase);
    if(g->data&&!valid(g,a,1)&&a<g->dataBase&&size>g->dataBase-a)size=g->dataBase-a;
    for(U i=0;i<size;i++)
        if(!src[i]) {g->r[0]=i;return 1;}
    return 0;
}
