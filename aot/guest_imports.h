/* Second group of imports. Unsupported input returns 0 and stops the module. */
static int guest_terminate(Guest *g){g->exited=1;g->terminated=0xc0000409u;return 0;}
static int win_TerminateProcess(Guest *g){
    if(g->r[1]!=~0ULL)return 0;
    g->exited=1;g->terminated=(W)g->r[2];return 0;
}
static int image_word(Guest *g,U rva,W n,U *value){
    if(rva>g->imageSize||n>g->imageSize-rva)return 0;
    const B *p=readable(g,g->imageBase+rva,n);
    if(!p)return 0;
    *value=0;__builtin_memcpy(value,p,n);return 1;
}
/* Search the mapped PE exception directory for an RVA. *entry is 0 for a leaf. */
static int function_entry(Guest *g,U pc,U *entry){
    U header,magic,table,size;
    *entry=0;
    if(!image_word(g,60,4,&header)||!image_word(g,header,4,&magic)||magic!=0x4550||
       !image_word(g,header+24,2,&magic)||magic!=0x20b||
       !image_word(g,header+160,4,&table)||!image_word(g,header+164,4,&size)||size%12)return 0;
    U lo=0,hi=size/12,start,end,unwind;
    while(lo<hi){
        U mid=lo+(hi-lo)/2,at=table+12*mid;
        if(!image_word(g,at,4,&start)||!image_word(g,at+4,4,&end)||!image_word(g,at+8,4,&unwind))return 0;
        if(pc<start)hi=mid;
        else if(pc>=end)lo=mid+1;
        else{
            if(unwind&1){at=unwind&~1ULL;if(!image_word(g,at,4,&start))return 0;}
            *entry=at;break;
        }
    }
    return 1;
}
/* The optional history cache is left unchanged. Only the main image can
   contain a guest PC. */
static int win_RtlLookupFunctionEntry(Guest *g){
    U pc=g->r[1],out=g->r[2],entry;
    if(!g->image||!writable(g,out,8))return 0;
    g->r[0]=0;
    if(pc<g->imageBase||pc-g->imageBase>=g->imageSize)return store_guest(g,out,0,8);
    if(!function_entry(g,pc-g->imageBase,&entry))return 0;
    if(entry)g->r[0]=g->imageBase+entry;
    return store_guest(g,out,g->imageBase,8);
}
/* One RUNTIME_FUNCTION with its UNWIND_INFO header. Only version 1 is known. */
typedef struct {U begin,end,info,codes;W flags,prolog,count,frame,offset;} UnwindEntry;
static int unwind_entry(Guest *g,U at,UnwindEntry *e){
    U head;
    if(!image_word(g,at,4,&e->begin)||!image_word(g,at+4,4,&e->end)||!image_word(g,at+8,4,&e->info)||
       (e->info&3)||!image_word(g,e->info,4,&head)||(head&7)!=1)return 0;
    e->flags=(W)head>>3&31;e->prolog=(W)head>>8&255;e->count=(W)head>>16&255;
    e->frame=(W)head>>24&15;e->offset=(W)head>>28;
    /* A chained entry or a handler follows the codes, padded to an even count. */
    e->codes=e->info+4;
    return 1;
}
static U unwind_tail(const UnwindEntry *e){return e->codes+2*((e->count+1)&~1u);}
static int unwind_primary(Guest *g,UnwindEntry *e){
    for(W i=0;e->flags&4;i++)if(i==32||!unwind_entry(g,unwind_tail(e),e))return 0;
    return 1;
}
static int stack_word(Guest *g,U p,U *value){
    const B *s=readable(g,p,8);
    if(!s)return 0;
    __builtin_memcpy(value,s,8);return 1;
}
/* Decode the instructions at pc. 1 means an epilogue, whose remaining effect
   except the return is applied to n. 0 leaves n alone, -1 is unreadable. */
static int unwind_epilogue(Guest *g,U pc,const UnwindEntry *e,U *n){
    U t[16],w,d=0,p=pc;
    int broken=0;
    for(W i=0;i<16;i++)t[i]=n[i];
    if(!image_word(g,p,4,&w))return -1;
    W modrm=(W)w>>16&0xf8,reg=(W)(w&1)<<3|((W)w>>16&7);
    U near=(U)(long long)(signed char)(w>>24);
    if((w&0xffffff)==0xc48348){t[4]+=near;p+=4;}
    else if((w&0xffffff)==0xc48148){
        if(!image_word(g,p+3,4,&d))return -1;
        t[4]+=(U)(long long)(int)d;p+=7;
    }else if((w&0xfffe)==0x8d48&&reg&&reg==e->frame){
        if(modrm==0x60){t[4]=t[reg]+near;p+=4;}
        else if(modrm==0xa0){
            if(!image_word(g,p+3,4,&d))return -1;
            t[4]=t[reg]+(U)(long long)(int)d;p+=7;
        }
    }
    for(;;){
        if(!image_word(g,p,2,&w))return -1;
        if((w&0xf8)==0x58){reg=(W)w&7;p++;}
        else if((w&0xf8f0)==0x5840){reg=(W)(w&1)<<3|((W)w>>8&7);p+=2;}
        else break;
        if(!stack_word(g,t[4],&d))broken=1;
        t[reg]=d;t[4]+=8;
    }
    /* A BND prefix does not change the transfer. */
    if((w&255)==0xf2){p++;if(!image_word(g,p,2,&w))return -1;}
    W op=(W)w&255;
    int found=op==0xc3||op==0xc2||w==0xc3f3||w==0x25ff;
    if(op==0xeb||op==0xe9){
        U target=p+2+(U)(long long)(signed char)(w>>8);
        if(op==0xe9){
            if(!image_word(g,p+1,4,&d))return -1;
            target=p+5+(U)(long long)(int)d;
        }
        /* A jump leaves unless it stays in this function or its chained parts.
           Jumping to the start is a tail call to itself. */
        if(target>=e->begin&&target<e->end)found=target==e->begin&&!(e->flags&4);
        else{
            U at;
            UnwindEntry own=*e,other;
            if(target>=g->imageSize)found=1;
            else{
                if(!function_entry(g,target,&at))return -1;
                if(!at)found=1;
                else{
                    if(!unwind_entry(g,at,&other)||!unwind_primary(g,&other)||!unwind_primary(g,&own))return -1;
                    found=own.begin!=other.begin||target==own.begin;
                }
            }
        }
    }else if((w&0xfff8)==0xff48){
        if(!image_word(g,p+2,1,&d))return -1;
        found=(d&0x38)==0x20;
    }
    if(!found)return 0;
    if(broken)return -1;
    for(W i=0;i<16;i++)n[i]=t[i];
    return 1;
}
/* Read the code at *i and step past it. 0 is unreadable, unknown or cut short. */
static int unwind_code(Guest *g,const UnwindEntry *e,W *i,U *code,U *extra){
    *extra=0;
    if(!image_word(g,e->codes+2**i,2,code))return 0;
    W op=(W)*code>>8&15,arg=(W)*code>>12;
    W slots=op==1?2+arg:op==4||op==8?2:op==5||op==9?3:1;
    if((op==1&&arg>1)||op==6||op==7||op>10||(op==10&&arg>1)||slots>e->count-*i||
       (slots>1&&!image_word(g,e->codes+2**i+2,2*(slots-1),extra)))return 0;
    *i+=slots;return 1;
}
/* Undo one frame of the main image in a guest CONTEXT. Context pointers and
   UNWIND_INFO version 2 stop the module. */
static int win_RtlVirtualUnwind(Guest *g){
    U sp=g->r[4],pc=g->r[8]-g->imageBase,ctx,data,frame,pointers,n[16],rip,v;
    UnwindEntry e;
    if(!g->image||g->r[2]!=g->imageBase||!stack_word(g,sp+32,&ctx)||!stack_word(g,sp+40,&data)||
       !stack_word(g,sp+48,&frame)||!stack_word(g,sp+56,&pointers)||pointers)return 0;
    B *c=writable(g,ctx,1232);
    if(!c||(ctx&15)||!writable(g,data,8)||!writable(g,frame,8)||!unwind_entry(g,g->r[9]-g->imageBase,&e))return 0;
    __builtin_memcpy(n,c+120,128);
    U base=n[4],handler=0;
    if(e.frame){
        W set=(W)(pc-e.begin)>=e.prolog||(e.flags&4);
        for(W i=0;!set&&i<e.count;){
            if(!unwind_code(g,&e,&i,&v,&rip))return 0;
            if((v>>8&15)==3){set=(W)(pc-e.begin)>=(v&255);break;}
        }
        if(set)base=n[e.frame]-16*e.offset;
    }
    W machine=0;
    /* Like ntdll, a function without unwind codes, counting its chain, is not
       searched for an epilogue. */
    UnwindEntry part=e;
    for(W i=0;!part.count&&part.flags&4;i++)if(i==32||!unwind_entry(g,unwind_tail(&part),&part))return 0;
    int epilogue=part.count?unwind_epilogue(g,pc,&e,n):0;
    if(epilogue<0)return 0;
    /* ntdll reports the return address slot here. Measured on Windows 11. */
    if(epilogue&&e.frame)base=n[4];
    for(W depth=0;!epilogue;depth++){
        W at=(W)(pc-e.begin);
        machine=0;
        for(W i=0;i<e.count;){
            U code,extra;
            if(!unwind_code(g,&e,&i,&code,&extra))return 0;
            W op=(W)code>>8&15,arg=(W)code>>12;
            if(at<(code&255))continue;
            if(op==0){if(!stack_word(g,n[4],&n[arg]))return 0;n[4]+=8;}
            else if(op==1)n[4]+=arg?extra:8*extra;
            else if(op==2)n[4]+=8*arg+8;
            else if(op==3)n[4]=n[e.frame]-16*e.offset;
            else if(op<6){if(!stack_word(g,base+(op==4?8*extra:extra),&n[arg]))return 0;}
            else if(op<10){
                const B *s=readable(g,base+(op==8?16*extra:extra),16);
                if(!s)return 0;
                __builtin_memcpy(c+416+16*arg,s,16);
            }else{
                U top=n[4]+8*arg;
                if(!stack_word(g,top,&rip)||!stack_word(g,top+24,&n[4]))return 0;
                machine=1;
            }
        }
        if(!(e.flags&4))break;
        if(depth==32||!unwind_entry(g,unwind_tail(&e),&e))return 0;
    }
    if(!machine){if(!stack_word(g,n[4],&rip))return 0;n[4]+=8;}
    if(!epilogue&&(W)(pc-e.begin)>=e.prolog&&(e.flags&(W)g->r[1])){
        U tail=unwind_tail(&e);
        if(!image_word(g,tail,4,&v))return 0;
        handler=g->imageBase+v;
        store_guest(g,data,g->imageBase+tail+4,8);
    }
    __builtin_memcpy(c+120,n,128);
    store_guest(g,ctx+248,rip,8);
    g->r[0]=handler;return store_guest(g,frame,base,8);
}
static int win_GetCommandLineW(Guest *g){g->r[0]=g->commandLine;return g->commandLine!=0;}
/* The guest always runs as an en-US user. Other locales and fields stop. */
static int win_GetACP(Guest *g){g->r[0]=1252;return 1;}
static int guest_text(Guest *g,U dst,U capacity,const char *s,W extra){
    U n=0;
    while(s[n])n++;
    n+=1+extra;
    if(capacity&&capacity<n){g->error=122;g->r[0]=0;return 1;}
    if(capacity)for(U i=0;i<n;i++)if(!store_guest(g,dst+2*i,i<n-1-extra?(B)s[i]:0,2))return 0;
    g->r[0]=n;return 1;
}
static int win_GetUserDefaultLocaleName(Guest *g){
    if((int)g->r[2]<=0)return 0;
    return guest_text(g,g->r[1],(W)g->r[2],"en-US",0);
}
static int win_GetLocaleInfoEx(Guest *g){
    U name=g->r[1];
    W type=(W)g->r[2];
    if(((int)g->r[9])<0||(name&&!guest_equals(g,name,"en-us",1)))return 0;
    const char *s=type==0x59?"en":type==0x5a?"US":type==0x5c?"en-US":0;
    return s&&guest_text(g,g->r[8],(W)g->r[9],s,0);
}
static int win_GetUserPreferredUILanguages(Guest *g){
    U count=g->r[2],buffer=g->r[8],length=g->r[9];
    const B *p=readable(g,length,4);
    if((W)g->r[1]!=8||!p||!writable(g,count,4))return 0;
    W capacity;__builtin_memcpy(&capacity,p,4);
    if(!buffer&&capacity)return 0;
    if(!guest_text(g,buffer,capacity,"en-US",1))return 0;
    if(!store_guest(g,length,7,4))return 0;
    if(!g->r[0])return 1;
    g->r[0]=1;return store_guest(g,count,1,4);
}
static int win_GetCurrentProcess(Guest *g){g->r[0]=~0ULL;return 1;}
/* No debugger is ever attached, so valid text has no observable effect. */
static int win_OutputDebugStringW(Guest *g){
    for(U p=g->r[1];p;p+=2){
        W c;
        if(!crt_char(g,p,2,&c))return 0;
        if(!c)break;
    }
    return 1;
}
/* CONTEXT for AMD64 at the return address. PF and AF are not tracked by the
   translator and read as zero. FP state holds only MXCSR and XMM registers. */
static int guest_capture(Guest *g,U rip,U rsp){
    U p=g->r[1];
    B *c=writable(g,p,1232);
    if(!c||(p&15))return 0;
    /* Integer order in CONTEXT matches x86 register numbers. */
    for(W i=0;i<1232;i++)c[i]=0;
    store_guest(g,p+48,0x10000fu,4);          /* CONTROL|INTEGER|SEGMENTS|FLOATING_POINT */
    store_guest(g,p+52,0x1f80,4);
    store_guest(g,p+56,0x33,2);store_guest(g,p+58,0x2b,2);store_guest(g,p+60,0x2b,2);
    store_guest(g,p+62,0x53,2);store_guest(g,p+64,0x2b,2);store_guest(g,p+66,0x2b,2);
    store_guest(g,p+68,0x202u|(g->c&1)|(g->z&1)<<6|(g->s&1)<<7|(g->o&1)<<11,4);
    for(W i=0;i<16;i++)store_guest(g,p+120+8*i,i==4?rsp:g->r[i],8);
    store_guest(g,p+248,rip,8);
    store_guest(g,p+256,0x27f,2);store_guest(g,p+280,0x1f80,4);store_guest(g,p+284,0xffff,4);
    for(W i=0;i<16;i++)__builtin_memcpy(c+416+16*i,&g->v[i][0],16);
    return 1;
}
static int crt_realloc(Guest *g){
    ModuleCRT *c=g->crt;
    U old=g->r[1],n=g->r[2],size=0;
    if(!old||!n){
        if(!old)g->r[1]=n;
        int ok=crt_heap(g,old!=0);
        if(ok&&old)g->r[0]=0;
        return ok;
    }
    if(!c||!c->heapSize||!valid(g,c->heap,c->heapSize))return 0;
    for(W i=0;i<CRT_SLOTS;i++)if(c->length[i]&&c->alloc[i]==old)size=c->length[i];
    if(!size)return 0;
    if(n<=size){g->r[0]=old;return 1;}
    g->r[1]=n;
    if(!crt_heap(g,0))return 0;
    U fresh=g->r[0];
    if(!fresh)return 1;
    B *dst=writable(g,fresh,size),*src=writable(g,old,size);
    if(!dst||!src)return 0;
    for(U i=0;i<size;i++)dst[i]=src[i];
    g->r[1]=old;
    if(!crt_heap(g,1))return 0;
    g->r[0]=fresh;return 1;
}
static int crt_search(Guest *g,W size){
    for(U p=g->r[1];;p+=size){
        for(U k=0;;k+=size){
            W want,have;
            if(!crt_char(g,g->r[2]+k,size,&want))return 0;
            if(!want){g->r[0]=p;return 1;}
            if(!crt_char(g,p+k,size,&have))return 0;
            if(!have){g->r[0]=0;return 1;}
            if(have!=want)break;
        }
    }
}
static int crt_strstr(Guest *g){return crt_search(g,1);}
static int crt_wcsstr(Guest *g){return crt_search(g,2);}
static int crt_wcscpy(Guest *g){
    for(U k=0;;k+=2){
        W c;
        if(!crt_char(g,g->r[2]+k,2,&c)||!store_guest(g,g->r[1]+k,c,2))return 0;
        if(!c){g->r[0]=g->r[1];return 1;}
    }
}
/* C locale, ASCII only. Results are the UCRT character type bits. */
static int crt_type(Guest *g,W mask){
    W c=(W)g->r[1]&65535,bits=0;
    if(c>127&&c!=65535)return 0;
    if(c>='0'&&c<='9')bits=4;
    else if(c>='A'&&c<='Z')bits=0x101;
    else if(c>='a'&&c<='z')bits=0x102;
    g->r[0]=bits&mask;return 1;
}
static int crt_iswalpha(Guest *g){return crt_type(g,0x103);}
static int crt_iswalnum(Guest *g){return crt_type(g,0x107);}
static int crt_iswdigit(Guest *g){return crt_type(g,4);}
static W crt_digit(W c){
    return c>='0'&&c<='9'?c-'0':c>='a'&&c<='z'?c-'a'+10:c>='A'&&c<='Z'?c-'A'+10:99;
}
/* Overflow needs errno, so it is refused instead of returning a clamped value. */
static int crt_integer(Guest *g,W size,W bits,W is_signed){
    U start=g->r[1],p=start,end=g->r[2],v=0;
    W base=(W)g->r[8],c,minus,digits=0;
    if(base==1||base>36)return 0;
    do{
        if(!crt_char(g,p,size,&c))return 0;
        p+=size;
    }while(crt_space(c));
    minus=c=='-';
    if(minus||c=='+'){if(!crt_char(g,p,size,&c))return 0;p+=size;}
    if(c=='0'&&(base==0||base==16)){
        W x,d;
        if(!crt_char(g,p,size,&x))return 0;
        if(x=='x'||x=='X'){
            if(!crt_char(g,p+size,size,&d)||crt_digit(d)>=16)return 0;
            c=d;p+=2*size;base=16;
        }else if(!base)base=8;
    }
    if(!base)base=10;
    U top=bits==64?~0ULL:0xffffffffULL,limit=is_signed?(top>>1)+minus:top;
    while(crt_digit(c)<base){
        unsigned __int128 next=(unsigned __int128)v*base+crt_digit(c);
        if(next>limit)return 0;
        v=(U)next;digits=1;
        if(!crt_char(g,p,size,&c))return 0;
        p+=size;
    }
    if(size==2&&c>127)return 0;
    if(end&&!store_guest(g,end,digits?p-size:start,8))return 0;
    if(minus)v=0-v;
    g->r[0]=bits==64?v:(W)v;return 1;
}
static int crt_strtol(Guest *g){return crt_integer(g,1,32,1);}
static int crt_wcstol(Guest *g){return crt_integer(g,2,32,1);}
static int crt_strtoul(Guest *g){return crt_integer(g,1,32,0);}
static int crt_wcstoul(Guest *g){return crt_integer(g,2,32,0);}
static int crt__strtoi64(Guest *g){return crt_integer(g,1,64,1);}
static int crt__wcstoi64(Guest *g){return crt_integer(g,2,64,1);}
static int crt__strtoui64(Guest *g){return crt_integer(g,1,64,0);}
static int crt__wcstoui64(Guest *g){return crt_integer(g,2,64,0);}
static int crt__wtoi64(Guest *g){g->r[2]=0;g->r[8]=10;return crt_integer(g,2,64,1);}
static int crt_modf(Guest *g){
    double x;__builtin_memcpy(&x,&g->v[0][0],8);
    if(!__builtin_isfinite(x))return 0;
    double whole=__builtin_trunc(x),part=__builtin_copysign(x-whole,x);
    U bits;__builtin_memcpy(&bits,&whole,8);
    if(!store_guest(g,g->r[2],bits,8))return 0;
    __builtin_memcpy(&g->v[0][0],&part,8);return 1;
}
/* The loader publishes an empty environment. No name can be found in it. */
static int crt_getenv(Guest *g){
    if(!g->crt||!g->crt->env||!valid(g,g->crt->env,8)||read_le(g,g->crt->env,8))return 0;
    for(U p=g->r[1];;p++){
        W c;
        if(!crt_char(g,p,1,&c))return 0;
        if(!c)break;
    }
    g->r[0]=0;return 1;
}
/* _Mtx_internal_imp_t is opaque: type at 0, a recursive guest critical section
   at 8. MSVCP also lets the owner lock a plain mutex again. */
static int guest_mutex(Guest *g,W op){
    U p=g->r[1],r2=g->r[2],r8=g->r[8];
    if((p&7)||!writable(g,p,80))return 0;
    if(op==1){
        W type=(W)r2;
        for(W i=0;i<10;i++)store_guest(g,p+8*i,0,8);
        store_guest(g,p,type,4);
        g->r[2]=g->r[8]=0;
    }
    g->r[1]=p+8;
    int ok=guest_critical(g,op);
    g->r[1]=p;g->r[2]=r2;g->r[8]=r8;
    if(ok&&(op==2||op==4))g->r[0]=0;
    return ok;
}

typedef struct {U dst,count,pos;W size;} Format;
static int format_put(Guest *g,Format *f,W c){
    if(f->dst&&f->pos<f->count&&!store_guest(g,f->dst+f->pos*f->size,c,f->size))return 0;
    f->pos++;return 1;
}
static int format_fill(Guest *g,Format *f,W c,W n){
    while(n--)if(!format_put(g,f,c))return 0;
    return 1;
}
/* Integer, character and string conversions. Floating point, %n, unknown
   conversions and non-ASCII narrow/wide conversion stop the module. */
static int guest_format(Guest *g,W size){
    U options=g->r[1],fmt=g->r[9],sp=g->r[4];
    if(options&~7ULL||!valid(g,sp,48)||read_le(g,sp+32,8))return 0;
    U args=read_le(g,sp+40,8);
    Format f={g->r[2],g->r[8],0,size};
    if(!f.dst&&f.count)return 0;
#define FORMAT_ARG(name) \
    U name;{const B *q=readable(g,args,8);if(!q)return 0;__builtin_memcpy(&name,q,8);args+=8;}
#define FORMAT_NEXT if(!crt_char(g,fmt,size,&c))return 0;fmt+=size;
    for(;;){
        W c;
        FORMAT_NEXT
        if(!c)break;
        if(c!='%'){if(!format_put(g,&f,c))return 0;continue;}
        FORMAT_NEXT
        if(c=='%'){if(!format_put(g,&f,c))return 0;continue;}
        W left=0,plus=0,space=0,alt=0,zero=0,width=0,precision=~0u,len=0;
        for(;;){
            if(c=='-')left=1;else if(c=='+')plus=1;else if(c==' ')space=1;
            else if(c=='#')alt=1;else if(c=='0')zero=1;else break;
            FORMAT_NEXT
        }
        if(c=='*'){
            FORMAT_ARG(v)
            int n=(int)v;
            if(n<0){left=1;width=0u-(W)n;}else width=(W)n;
            FORMAT_NEXT
        }else while(c>='0'&&c<='9'){
            width=width*10+c-'0';if(width>4096)return 0;
            FORMAT_NEXT
        }
        if(c=='.'){
            precision=0;
            FORMAT_NEXT
            if(c=='*'){
                FORMAT_ARG(v)
                precision=(int)v<0?~0u:(W)v;
                FORMAT_NEXT
            }else while(c>='0'&&c<='9'){
                precision=precision*10+c-'0';if(precision>4096)return 0;
                FORMAT_NEXT
            }
        }
        if(width>4096||(precision!=~0u&&precision>4096))return 0;
        /* len: 1 hh, 2 h, 3 l or w, 4 eight bytes */
        if(c=='h'){len=2;FORMAT_NEXT if(c=='h'){len=1;FORMAT_NEXT}}
        else if(c=='l'){len=3;FORMAT_NEXT if(c=='l'){len=4;FORMAT_NEXT}}
        else if(c=='w'){len=3;FORMAT_NEXT}
        else if(c=='z'||c=='t'||c=='j'){len=4;FORMAT_NEXT}
        else if(c=='I'){
            FORMAT_NEXT
            len=4;
            if(c=='6'||c=='3'){
                W first=c;
                FORMAT_NEXT
                if(c!=(first=='6'?'4':'2'))return 0;
                if(first=='3')len=0;
                FORMAT_NEXT
            }
        }
        if(c=='c'||c=='C'||c=='s'||c=='S'){
            W natural=size==2&&(options&4)!=0;
            W wide=len==3?1:len==2?0:c=='c'||c=='s'?natural:!natural;
            if(len==1||len==4)return 0;
            FORMAT_ARG(v)
            W in=wide?2:1,n=0,one=(W)v&(wide?65535u:255u);
            int text=c=='s'||c=='S';
            const char *null=0;
            if(text){
                if(!v)null="(null)";
                for(;n<precision;n++){
                    W ch;
                    if(null)ch=(B)null[n];else if(!crt_char(g,v+(U)n*in,in,&ch))return 0;
                    if(!ch)break;
                    if(n==0x7fffffff)return 0;
                }
            }else n=1;
            W pad=width>n?width-n:0;
            if(!left&&!format_fill(g,&f,zero?'0':' ',pad))return 0;
            for(W i=0;i<n;i++){
                W ch=one;
                if(null)ch=(B)null[i];else if(text&&!crt_char(g,v+(U)i*in,in,&ch))return 0;
                if(!null&&in!=size&&ch>127)return 0;
                if(!format_put(g,&f,ch))return 0;
            }
            if(left&&!format_fill(g,&f,' ',pad))return 0;
            continue;
        }
        W is_signed=c=='d'||c=='i',base=c=='o'?8:c=='x'||c=='X'||c=='p'?16:10;
        if(!is_signed&&c!='u'&&base==10)return 0;
        if(c=='p'){if(alt||plus||space||zero||precision!=~0u||len)return 0;len=4;precision=16;}
        FORMAT_ARG(v)
        W bits=len==1?8:len==2?16:len==4?64:32,minus=0;
        if(bits<64){
            v&=(1ULL<<bits)-1;
            if(is_signed&&(v>>(bits-1)))v|=~0ULL<<bits;
        }
        if(is_signed&&(v>>63)){minus=1;v=0-v;}
        B digits[24],prefix[2];
        W n=0,extra=0,upper=c=='X'||c=='p';
        U rest=v;
        while(rest){
            W d=(W)(rest%base);rest/=base;
            digits[n++]=(B)(d<10?'0'+d:(upper?'A':'a')+d-10);
        }
        if(precision==~0u){if(!n)digits[n++]='0';}
        else zero=0;
        W zeros=precision!=~0u&&precision>n?precision-n:0;
        if(alt&&base==8&&!zeros&&(!n||digits[n-1]!='0'))zeros=1;
        if(alt&&base==16&&v){prefix[extra++]='0';prefix[extra++]=(B)c;}
        if(is_signed&&(minus||plus||space))prefix[extra++]=minus?'-':plus?'+':' ';
        W used=n+zeros+extra,pad=width>used?width-used:0;
        if(!left&&!zero&&!format_fill(g,&f,' ',pad))return 0;
        for(W i=0;i<extra;i++)if(!format_put(g,&f,prefix[i]))return 0;
        if(!left&&zero&&!format_fill(g,&f,'0',pad))return 0;
        if(!format_fill(g,&f,'0',zeros))return 0;
        while(n)if(!format_put(g,&f,digits[--n]))return 0;
        if(left&&!format_fill(g,&f,' ',pad))return 0;
    }
#undef FORMAT_ARG
#undef FORMAT_NEXT
    if(f.pos>0x7fffffff)return 0;
    if(f.dst){
        if(f.pos<f.count){if(!store_guest(g,f.dst+f.pos*size,0,size))return 0;}
        else{
            /* Only standard snprintf truncation is modelled. */
            if(!(options&2)||(options&1))return 0;
            if(f.count&&!store_guest(g,f.dst+(f.count-1)*size,0,size))return 0;
        }
    }
    g->r[0]=f.pos;return 1;
}
