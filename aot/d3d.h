/* One offscreen pass, a fixed float2 + float4 input layout and triangle lists. */
typedef struct {
    W count, start, indexed;
    int bias;
} ORDraw;
typedef struct {
    unsigned char vertices[32768], indices[8192];
    W vertexBytes, indexBytes, stride, vertexOffset, indexOffset, indexWidth;
    W primitive, drawCount;
    float clear[4], viewport[6];
    ORDraw draws[8];
} ORFrame;

enum { DEV=0x11000, CTX=0x11010, VB=0x11020, IB=0x11030, RTV=0x11040,
       DVT=0x11200, CVT=0x11400, ENTRY=0x800000 };
static ORFrame *frame(Guest *g){return (ORFrame *)g->graphics;}
static int win_D3D11CreateDevice(Guest *g){
    U sp=g->r[4];
    if(!frame(g)||!valid(g,sp,80)||g->r[1]||g->r[2]!=1||g->r[8]||g->r[9])return 0;
    if(read_le(g,sp+32,8)||read_le(g,sp+40,4)||read_le(g,sp+48,4)!=7)return 0;
    U dev=read_le(g,sp+56,8),level=read_le(g,sp+64,8),ctx=read_le(g,sp+72,8);
    if(!valid(g,dev,8)||!valid(g,ctx,8)||(level&&!valid(g,level,4))||
       !valid(g,DEV,8)||!valid(g,CTX,8)||!valid(g,DVT,32)||!valid(g,CVT,408))return 0;
    write_le(g,DEV,DVT,8);write_le(g,CTX,CVT,8);
    write_le(g,DVT+3*8,ENTRY+3*16,8);
    W slots[]={12,13,18,19,24,44,50};
    for(W i=0;i<7;i++)write_le(g,CVT+8*slots[i],ENTRY+16*slots[i],8);
    write_le(g,dev,DEV,8);write_le(g,ctx,CTX,8);
    if(level)write_le(g,level,0xb000,4);
    g->r[0]=0;
    return 1;
}
static int win_CreateBuffer(Guest *g){
    U d=g->r[2],init=g->r[8],out=g->r[9];
    ORFrame *f=frame(g);
    if(!f||g->r[1]!=DEV||!valid(g,d,24)||!valid(g,init,16)||!valid(g,out,8)||f->drawCount)return 0;
    U p=read_le(g,init,8);
    W n=read_le(g,d,4),bind=read_le(g,d+8,4);
    if(!n||!valid(g,p,n)||read_le(g,d+4,4)>1||read_le(g,d+12,4)||read_le(g,d+16,4)||read_le(g,d+20,4))return 0;
    if(bind==1&&n<=sizeof f->vertices&&!f->vertexBytes){
        memcpy(f->vertices,g->mem+(p-g->base),n);f->vertexBytes=n;write_le(g,out,VB,8);
    }else if(bind==2&&n<=sizeof f->indices&&!f->indexBytes){
        memcpy(f->indices,g->mem+(p-g->base),n);f->indexBytes=n;write_le(g,out,IB,8);
    }else return 0;
    g->r[0]=0;return 1;
}
static int win_IASetVertexBuffers(Guest *g){
    ORFrame *f=frame(g);U sp=g->r[4]+8; /* COM thunk has pushed its return address. */
    if(!f||f->drawCount||g->r[1]!=CTX||g->r[2]||g->r[8]!=1||!valid(g,sp,48)||
       !valid(g,g->r[9],8)||read_le(g,g->r[9],8)!=VB)return 0;
    U s=read_le(g,sp+32,8),o=read_le(g,sp+40,8);
    if(!valid(g,s,4)||!valid(g,o,4)||read_le(g,s,4)!=24)return 0;
    f->stride=24;f->vertexOffset=read_le(g,o,4);
    return !(f->vertexOffset%4)&&f->vertexOffset<f->vertexBytes;
}
static int win_IASetIndexBuffer(Guest *g){
    ORFrame *f=frame(g);
    if(!f||f->drawCount||g->r[1]!=CTX||g->r[2]!=IB)return 0;
    f->indexWidth=g->r[8]==57?2:g->r[8]==42?4:0;
    f->indexOffset=(W)g->r[9];
    return f->indexWidth&&!(f->indexOffset%f->indexWidth)&&f->indexOffset<f->indexBytes;
}
static int win_IASetPrimitiveTopology(Guest *g){
    if(!frame(g)||g->r[1]!=CTX||g->r[2]!=4)return 0;
    frame(g)->primitive=4;return 1;
}
static int win_RSSetViewports(Guest *g){
    ORFrame *f=frame(g);
    if(!f||f->drawCount||g->r[1]!=CTX||g->r[2]!=1||!valid(g,g->r[8],24))return 0;
    float *v=f->viewport;
    memcpy(v,g->mem+(g->r[8]-g->base),24);
    return v[0]>=0&&v[1]>=0&&v[2]>0&&v[3]>0&&v[0]+v[2]<=512&&v[1]+v[3]<=288&&
           v[4]>=0&&v[5]<=1&&v[4]<=v[5];
}
static int win_ClearRenderTargetView(Guest *g){
    ORFrame *f=frame(g);
    if(!f||f->drawCount||g->r[1]!=CTX||g->r[2]!=RTV||!valid(g,g->r[8],16))return 0;
    memcpy(f->clear,g->mem+(g->r[8]-g->base),16);
    for(W i=0;i<4;i++)if(!(f->clear[i]>=0&&f->clear[i]<=1))return 0;
    return 1;
}
static int record_draw(Guest *g,W indexed){
    ORFrame *f=frame(g);
    if(!f||g->r[1]!=CTX||f->drawCount>=8||!f->stride||f->primitive!=4||!f->viewport[2])return 0;
    W n=g->r[2],first=g->r[8],width=f->indexWidth;
    int bias=indexed?(int)(W)g->r[9]:0;
    U capacity=(f->vertexBytes-f->vertexOffset)/f->stride;
    if(!n||n%3)return 0;
    if(indexed){
        if(!width||(U)first+n>(f->indexBytes-f->indexOffset)/width)return 0;
        for(W i=0;i<n;i++){
            W idx=0;
            memcpy(&idx,f->indices+f->indexOffset+(first+i)*width,width);
            long long v=(long long)idx+bias;
            if(v<0||(U)v>=capacity)return 0;
        }
    }else if((U)first+n>capacity)return 0;
    f->draws[f->drawCount++]=(ORDraw){n,first,indexed,bias};
    return 1;
}
static int win_Draw(Guest *g){return record_draw(g,0);}
static int win_DrawIndexed(Guest *g){return record_draw(g,1);}

