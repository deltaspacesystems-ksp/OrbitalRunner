/* One preferred-base AOT image, one loader thread. All host storage belongs
   to the caller. Guest virtual addresses never become host function pointers. */
typedef struct {
    U entry,tlsStart,tlsLength,tlsZero,tlsIndex;
    W attached;
} AotImage;
static int prepare_image(Guest *g,AotImage *m,const char *path){
    if(!g||!m||m->attached||!path||!g->crt||!g->mem||!g->image||!g->data||
       g->size<0x40000||(g->base&15)||g->base>~0ULL-g->size||
       g->imageBase>~0ULL-g->imageSize||g->dataBase<g->imageBase||
       g->dataSize>g->imageSize||g->dataBase-g->imageBase>g->imageSize-g->dataSize||
       m->entry<g->imageBase||m->entry-g->imageBase>=g->imageSize||
       (g->base<g->imageBase+g->imageSize&&g->imageBase<g->base+g->size))return 0;
    U len=0;
    while(len<1024&&path[len])len++;
    if(!len||len==1024)return 0;
    if(m->tlsIndex){
        if(m->tlsStart<g->imageBase||m->tlsLength>0x8000||m->tlsZero>0x8000-m->tlsLength||
           g->imageSize<m->tlsLength||m->tlsStart-g->imageBase>g->imageSize-m->tlsLength||
           g->dataSize<4||m->tlsIndex<g->dataBase||m->tlsIndex-g->dataBase>g->dataSize-4)return 0;
    }else if(m->tlsLength||m->tlsZero)return 0;
    U base=g->base;
    g->teb=base;
    write_le(g,base+48,base,8);
    write_le(g,base+8,base+0x40000,8);
    write_le(g,base+16,base+0x20000,8);
    g->staticTls=m->tlsIndex!=0;
    if(m->tlsIndex){
        if(!store_guest(g,m->tlsIndex,0,4))return 0;
        write_le(g,base+88,base+0x6000,8);
        write_le(g,base+0x6000,base+0x8000,8);
        for(U j=0;j<m->tlsLength;j++)g->mem[0x8000+j]=g->image[m->tlsStart-g->imageBase+j];
        for(U j=0;j<m->tlsZero;j++)g->mem[0x8000+m->tlsLength+j]=0;
    }
    g->crt->storage=base+0x2000;
    g->crt->heap=base+0x10000;g->crt->heapSize=0x10000;
    g->crt->env=base+0x5000;g->crt->argv=base+0x5010;
    g->modulePath=base+0x5100;
    for(U i=0;i<=len;i++)g->mem[0x5100+i]=(B)path[i];
    write_le(g,g->crt->argv,g->modulePath,8);
    write_le(g,g->crt->argv+8,0,8);
    /* Quoted UTF-16 command line. A non-ASCII path leaves it unavailable. */
    U line=base+0x5500;
    int ascii=1;
    write_le(g,line,'"',2);
    for(U i=0;i<len;i++){
        if((B)path[i]>127)ascii=0;
        write_le(g,line+2+2*i,(B)path[i],2);
    }
    write_le(g,line+2+2*len,'"',2);write_le(g,line+4+2*len,0,2);
    g->commandLine=ascii?line:0;
    return 1;
}
static int image_event(Guest *g,AotImage *m,W attach,int (*dispatch)(Guest *,U)){
    if(!dispatch||attach>1||attach==m->attached||!g->budget)return 0;
    U sp=g->base+0x3ffb8;
    g->r[4]=sp;g->r[1]=g->imageBase;g->r[2]=attach;g->r[8]=0;
    if(!dispatch(g,m->entry)||g->r[4]!=sp||(attach&&!(W)g->r[0]))return 0;
    m->attached=attach;
    return 1;
}
