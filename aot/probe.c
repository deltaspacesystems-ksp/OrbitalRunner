#include <stdlib.h>
static int probe(ORFrame *f){
    B arena[32768]={0};
    Guest g={.mem=arena,.size=sizeof arena,.base=0x10000,.budget=5000,.graphics=f};
    U *r=g.r;
    U sp=0x10800;
    r[4]=sp;r[2]=1;
    write_le(&g,sp+48,7,4);write_le(&g,sp+56,0x10100,8);
    write_le(&g,sp+64,0x10108,8);write_le(&g,sp+72,0x10110,8);
    if(!dx_device(&g)||r[0]||read_le(&g,0x10108,4)!=0xb000)return 0;
    U device=read_le(&g,0x10100,8),ctx=read_le(&g,0x10110,8);
    float step[]={0,0,16.0f/256,0};
    for(W i=0;i<3;i++){
        W n=i==2?sizeof step:i?sizeof elements:sizeof sky;
        if(n>sizeof arena-0x2000)return 0;
        memcpy(arena+0x2000,i==2?(const void*)step:i?(const void*)elements:(const void*)sky,n);
        write_le(&g,0x10200,n,4);write_le(&g,0x10204,i!=2,4);write_le(&g,0x10208,1u<<i,4);
        write_le(&g,0x10240,0x12000,8);
        r[1]=device;r[2]=0x10200;r[8]=0x10240;r[9]=0x10280+i*8;
        if(!dx_CreateBuffer(&g)||r[0])return 0;
    }
    write_le(&g,0x102a0,24,4);
    write_le(&g,sp+32,0x102a0,8);write_le(&g,sp+40,0x102a4,8);
    r[1]=ctx;r[2]=0;r[8]=1;r[9]=0x10280;
    if(!dx_IASetVertexBuffers(&g))return 0;
    r[2]=read_le(&g,0x10288,8);r[8]=57;r[9]=0;
    if(!dx_IASetIndexBuffer(&g))return 0;
    r[2]=4;
    if(!dx_IASetPrimitiveTopology(&g))return 0;
    float view[]={0,0,512,288,0,1},clear[]={0.035f,0.055f,0.145f,1};
    memcpy(arena+0x300,view,sizeof view);memcpy(arena+0x340,clear,sizeof clear);
    r[2]=1;r[8]=0x10300;
    if(!dx_RSSetViewports(&g))return 0;
    r[2]=RTV;r[8]=0x10340;
    if(!dx_ClearRenderTargetView(&g))return 0;
    r[2]=STARS;r[8]=0;
    if(!dx_Draw(&g))return 0;
    r[2]=sizeof elements/2-6;r[8]=0;r[9]=0;
    if(!dx_DrawIndexed(&g))return 0;
    r[2]=0;r[8]=1;r[9]=0x10290;
    if(!dx_VSSetConstantBuffers(&g))return 0;
    r[2]=5;
    if(!dx_IASetPrimitiveTopology(&g))return 0;
    W diamond=sizeof sky/24-4;
    r[2]=4;r[8]=3;r[9]=diamond;write_le(&g,sp+32,1,4);
    if(!dx_DrawInstanced(&g))return 0;
    step[1]=-20.0f/144;
    memcpy(arena+0x380,step,sizeof step);
    r[2]=CB;r[8]=0;r[9]=0;write_le(&g,sp+32,0x10380,8);
    if(!dx_UpdateSubresource(&g))return 0;
    r[2]=4;
    if(!dx_IASetPrimitiveTopology(&g))return 0;
    r[2]=6;r[8]=2;r[9]=sizeof elements/2-6;
    write_le(&g,sp+32,diamond,4);write_le(&g,sp+40,2,4);
    return dx_DrawIndexedInstanced(&g)&&r[4]==sp;
}
void *or_frame(void){
    ORFrame *f=calloc(1,sizeof *f);
    if(f&&!probe(f)){free(f);return 0;}
    return f;
}
void or_free(void *p){free(p);}
const void *or_bytes(void *p,unsigned int index){
    ORFrame *f=p;return index?f->indices:f->vertices;
}
unsigned int or_length(void *p,unsigned int index){
    ORFrame *f=p;return index?f->indexBytes:f->vertexBytes;
}
unsigned int or_param(void *p,unsigned int index){
    ORFrame *f=p;
    W values[]={f->vertexOffset,f->indexOffset,f->indexWidth,f->stride,f->drawCount};
    if(index<5)return values[index];
    index-=5;
    if(index/6>=f->drawCount)return 0;
    ORDraw *d=&f->draws[index/6];
    W state[]={d->primitive,d->instances,d->baseInstance,d->vertexOffset,d->indexOffset,d->indexWidth};
    return state[index%6];
}
float or_value(void *p,unsigned int index){
    ORFrame *f=p;
    if(index<10)return index<4?f->clear[index]:f->viewport[index-4];
    index-=10;
    if(index/10>=f->drawCount)return 0;
    ORDraw *d=&f->draws[index/10];
    return index%10<6?d->viewport[index%10]:d->transform[index%10-6];
}
int or_draw(void *p,unsigned int i,unsigned int *dst){
    ORFrame *f=p;
    if(i>=f->drawCount)return 0;
    ORDraw d=f->draws[i];
    dst[0]=d.count;dst[1]=d.start;dst[2]=d.indexed;dst[3]=(W)d.bias;
    return 1;
}
int graphics_test(void){
    ORFrame *f=or_frame();
    if(!f)return 0;
    int ok=f->drawCount==4&&!f->draws[0].indexed&&f->draws[1].indexed&&
           f->draws[0].count==STARS&&f->draws[1].count==sizeof elements/2-6&&
           or_param(f,17)==5&&or_param(f,18)==3&&or_param(f,19)==1&&
           or_param(f,23)==4&&or_param(f,24)==2&&or_param(f,25)==2&&
           f->draws[3].indexed&&f->draws[3].bias==(int)(sizeof sky/24)-4&&
           or_value(f,37)==0&&or_value(f,47)==-20.0f/144&&
           !memcmp(f->vertices,sky,sizeof sky)&&!memcmp(f->indices,elements,sizeof elements);
    Guest g={.graphics=f};
    g.r[1]=CTX;g.r[2]=3;g.r[8]=0xffffffffu;
    ok=ok&&!win_DrawIndexed(&g)&&!win_Draw(&g);
    g.r[8]=0;f->indices[0]=255;f->indices[1]=255;
    ok=ok&&!win_DrawIndexed(&g)&&f->drawCount==4;
    g.r[8]=1;
    ok=ok&&!win_DrawInstanced(&g)&&!win_DrawIndexedInstanced(&g);
    g.r[2]=CB;g.r[8]=0;
    ok=ok&&!win_UpdateSubresource(&g)&&f->drawCount==4;
    B stack[64]={0};
    g.mem=stack;g.size=sizeof stack;g.base=g.r[4]=0x10000;
    g.r[2]=3;g.r[8]=4097;
    ok=ok&&!win_DrawInstanced(&g);
    g.r[8]=2;write_le(&g,g.r[4]+40,0xffffffffu,4);
    ok=ok&&!win_DrawInstanced(&g);
    g.r[8]=0;
    for(W topology=1;topology<=3;topology++){
        g.r[2]=topology;
        ok=ok&&win_IASetPrimitiveTopology(&g);
        g.r[2]=1;
        if(topology!=1)ok=ok&&!win_Draw(&g);
        g.r[2]=topology;
        ok=ok&&win_Draw(&g)&&f->draws[topology+3].primitive==topology;
    }
    ok=ok&&f->drawCount==7&&win_Draw(&g)&&!win_Draw(&g);
    or_free(f);return ok;
}
