#include <stdlib.h>
static int loader_checks(B *arena){
    B image[4096]={0},globals[64]={0};
    ModuleCRT crt={0};
    Guest g={.mem=arena,.size=0x40000,.base=0x500000,.budget=500,
             .image=image,.imageBase=0x200000,.imageSize=sizeof image,.data=globals,
             .dataBase=0x200800,.dataSize=sizeof globals,.tid=9,.service=host_service,.crt=&crt};
    U thunk=0x210000;
    __builtin_memcpy(image+32,&thunk,8);
    image[128]=44;arena[0x8001]=99;
    AotImage m={0x200000,0x200080,1,7,0x200810,0};
    if(!prepare_image(&g,&m,"C:\\app\\loader.dll")||arena[0x8000]!=44||arena[0x8001])return 0;
    if(image_event(&g,&m,0,run_module)||!image_event(&g,&m,1,run_module))return 0;
    if(!m.attached||globals[0]!=1||g.r[0]!=9||!g.imported)return 0;
    U teb=0;__builtin_memcpy(&teb,globals+8,8);
    if(teb!=g.teb||image_event(&g,&m,1,run_module))return 0;
    g.r[1]=0x200820;
    if(!run_module(&g,0x200200)||g.r[0])return 0;
    g.r[2]=0x200100;
    if(!run_module(&g,0x200210)||g.r[0])return 0;
    g.r[2]=0x200110;
    if(!run_module(&g,0x200210)||g.r[0])return 0;
    g.r[10]=3;
    if(!run_module(&g,0x200220)||g.r[10]!=7||g.r[0])return 0;
    if(!image_event(&g,&m,0,run_module)||m.attached||globals[0])return 0;
    m.tlsIndex=0x20083e;
    return !prepare_image(&g,&m,"bad.dll");
}
int loader_test(void){
    B *arena=calloc(1,0x40000);
    if(!arena)return 0;
    int ok=loader_checks(arena);
    free(arena);
    return ok;
}
