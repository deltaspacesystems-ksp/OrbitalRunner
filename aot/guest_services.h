/* Win64 SRW state resides in the aligned guest word. The high bit marks
   exclusive ownership, otherwise the value counts concurrent readers. */
static int guest_srw(Guest *g,W op){
    U p=g->r[1],writer=1ULL<<63;
    U *lock=(U*)writable(g,p,8);
    if(!lock||(p&7)||((U)lock&7)||!g->tid)return 0;
    if(!op){__atomic_store_n(lock,0,__ATOMIC_RELEASE);return 1;}
    W shared=op&1,release=op>=5,attempt=op==3||op==4;
    for(;;){
        U old=__atomic_load_n(lock,__ATOMIC_ACQUIRE);
        U next;
        if(release){
            if(shared?(!old||(old&writer)):(old!=(writer|g->tid)))return 0;
            next=shared?old-1:0;
        }else if(shared?(old>=writer-1):(old!=0)){
            if(attempt){g->r[0]=0;return 1;}
            if(!g->budget)return 0;
            g->budget--;
            continue;
        }else next=shared?old+1:(writer|g->tid);
        if(__atomic_compare_exchange_n(lock,&old,next,0,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)){
            if(attempt)g->r[0]=1;
            return 1;
        }
        if(!g->budget)return 0;
        g->budget--;
    }
}
static int guest_spin(Guest *g){
    U p=g->r[1];
    B *cs=writable(g,p,40);
    if(!cs||(p&7)||((U)cs&7))return 0;
    g->r[0]=(W)__atomic_exchange_n((U*)(cs+32),(W)g->r[2],__ATOMIC_SEQ_CST);
    return 1;
}

/* C locale. A failed guest read never becomes an implicit terminator. */
static int crt_char(Guest *g,U p,W size,W *ch){
    const B *ptr=readable(g,p,size);
    if(!ptr)return 0;
    *ch=ptr[0]|(size==2?(W)ptr[1]<<8:0);
    return 1;
}
static int crt_compare(Guest *g,W size,U count){
    U a=g->r[1],b=g->r[2];
    W x=0,y=0;
    while(count--){
        if(!crt_char(g,a,size,&x)||!crt_char(g,b,size,&y))return 0;
        if(x!=y||!x)break;
        a+=size;b+=size;
    }
    g->r[0]=x==y?0:x<y?~0u:1;
    return 1;
}
static int crt_strncmp(Guest *g){return crt_compare(g,1,g->r[8]);}
static int crt_wcsncmp(Guest *g){return crt_compare(g,2,g->r[8]);}
static int crt_strcmp(Guest *g){return crt_compare(g,1,~0ULL);}
static int crt_wcscmp(Guest *g){return crt_compare(g,2,~0ULL);}
static int crt_find(Guest *g,W size,W last,W binary){
    W target=(W)g->r[2]&(size==2?65535u:255u);
    U n=binary?g->r[8]:~0ULL,p=g->r[1],result=0;
    while(n--){
        W c;
        if(!crt_char(g,p,size,&c))return 0;
        if(c==target){result=p;if(!last)break;}
        if(!binary&&!c)break;
        p+=size;
    }
    g->r[0]=result;return 1;
}
static int crt_strchr(Guest *g){return crt_find(g,1,0,0);}
static int crt_wcschr(Guest *g){return crt_find(g,2,0,0);}
static int crt_wcsrchr(Guest *g){return crt_find(g,2,1,0);}
static int crt_memchr(Guest *g){return crt_find(g,1,0,1);}
static int crt_wcslen(Guest *g){
    U p=g->r[1];
    for(U n=0;;n++,p+=2){
        W c;
        if(!crt_char(g,p,2,&c))return 0;
        if(!c){g->r[0]=n;return 1;}
    }
}
static int crt_wcsncpy(Guest *g){
    U p=g->r[1],s=g->r[2],n=g->r[8];
    W c=1;
    while(n--){
        if(c&&!crt_char(g,s,2,&c))return 0;
        if(!store_guest(g,p,c,2))return 0;
        s+=2;p+=2;
    }
    g->r[0]=g->r[1];return 1;
}
static W crt_space(W c){return c==32||(c>=9&&c<=13);}
static int crt_isspace(Guest *g){
    W c=(W)g->r[1];
    if(c>255&&c!=~0u)return 0;
    g->r[0]=crt_space(c)?8:0;return 1;
}
static int crt_iswspace(Guest *g){
    W c=(W)g->r[1]&65535;
    if(c>127&&c!=65535)return 0;
    g->r[0]=crt_space(c)?8:0;return 1;
}
static int crt_decimal(Guest *g,W size){
    U p=g->r[1],v=0;
    W c,minus;
    do{
        if(!crt_char(g,p,size,&c))return 0;
        p+=size;
    }while(crt_space(c));
    minus=c=='-';
    if(minus||c=='+'){
        if(!crt_char(g,p,size,&c))return 0;
        p+=size;
    }
    while(c>='0'&&c<='9'){
        v=v*10+(c-'0');
        if(v>2147483647ULL+minus)return 0;
        if(!crt_char(g,p,size,&c))return 0;
        p+=size;
    }
    if(size==2&&c>127)return 0;
    g->r[0]=(W)(minus?0-v:v);return 1;
}
static int crt__wtoi(Guest *g){return crt_decimal(g,2);}
static int crt_atoi(Guest *g){return crt_decimal(g,1);}
static int crt__finite(Guest *g){
    g->r[0]=(g->v[0][0][1]&0x7ff00000u)!=0x7ff00000u;return 1;
}
static int crt__isnan(Guest *g){
    U bits;__builtin_memcpy(&bits,&g->v[0][0],8);
    g->r[0]=(bits&0x7fffffffffffffffULL)>0x7ff0000000000000ULL;return 1;
}
#define CRT_UNARY(name,type,fn,domain) \
static int crt_##name(Guest *g){ \
    type x;__builtin_memcpy(&x,&g->v[0][0],sizeof x); \
    if(!__builtin_isfinite(x)||!(domain))return 0; \
    type result=fn(x);__builtin_memcpy(&g->v[0][0],&result,sizeof result);return 1; \
}
CRT_UNARY(truncf,float,__builtin_truncf,1)
CRT_UNARY(trunc,double,__builtin_trunc,1)
CRT_UNARY(floorf,float,__builtin_floorf,1)
CRT_UNARY(floor,double,__builtin_floor,1)
CRT_UNARY(ceilf,float,__builtin_ceilf,1)
CRT_UNARY(ceil,double,__builtin_ceil,1)
CRT_UNARY(fabsf,float,__builtin_fabsf,1)
CRT_UNARY(fabs,double,__builtin_fabs,1)
CRT_UNARY(sqrtf,float,__builtin_sqrtf,x>=0)
CRT_UNARY(sqrt,double,__builtin_sqrt,x>=0)
#undef CRT_UNARY
