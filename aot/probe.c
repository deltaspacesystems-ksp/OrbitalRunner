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
    for(W i=0;i<2;i++){
        W n=i?sizeof elements:sizeof sky;
        if(n>sizeof arena-0x2000)return 0;
        memcpy(arena+0x2000,i?(const void*)elements:(const void*)sky,n);
        write_le(&g,0x10200,n,4);write_le(&g,0x10204,1,4);write_le(&g,0x10208,i+1,4);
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
    r[2]=sizeof elements/2;r[8]=0;r[9]=0;
    return dx_DrawIndexed(&g)&&r[4]==sp;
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
    return index<5?values[index]:0;
}
float or_value(void *p,unsigned int index){
    ORFrame *f=p;return index<4?f->clear[index]:index<10?f->viewport[index-4]:0;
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
    int ok=f->drawCount==2&&!f->draws[0].indexed&&f->draws[1].indexed&&
           f->draws[0].count==STARS&&f->draws[1].count==sizeof elements/2&&
           !memcmp(f->vertices,sky,sizeof sky)&&!memcmp(f->indices,elements,sizeof elements);
    Guest g={.graphics=f};
    g.r[1]=CTX;g.r[2]=3;g.r[8]=0xffffffffu;
    ok=ok&&!record_draw(&g,1)&&!record_draw(&g,0);
    g.r[8]=0;f->indices[0]=255;f->indices[1]=255;
    ok=ok&&!record_draw(&g,1)&&f->drawCount==2;
    or_free(f);return ok;
}
