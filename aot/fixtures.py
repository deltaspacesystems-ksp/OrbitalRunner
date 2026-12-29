"""Original, non-game test vectors used on the host and in the IPA."""
import struct
from blocks import HEADER, compile_body, Unsupported
from lift import translate, HEADER as LEAF

cases = {
    'idiv32':'f7f9 c3',
    'udiv32':'f7f1 c3',
    'to_int':'f30f2cc0 c3',
    'shift_pair':'660f73d804 0f5ac0 f2480f2cc0 c3',
    'mix':'0f14c1 0fc6c01b c3',
    'scalar_float':'f30f59c1 f30f58c2 f30f5cc1 c3',
    'lanes':'f30f1001 f20f1102 c3',
    'rotate':'48d1c0 48c1f802 4899 c3',
    'undefined_of':'48c1e002 7001 c3 c3',
    'partial':'b480 0fbfc8 0fbe d4 66ffc0 0f95c3 c3',
    'relative':'488d05f90f0000 486308 c3',
    'mem_flags':'800101 803900 0f94c0 0f45d3 c3',
    'sum_double':'31c0 85c9 7407 01c8 83e901 75f9 e801000000 c3 01c0 c3',
    'signed_less':'31c0 39d1 7c01 c3 b801000000 c3',
    'unsigned_less':'31c0 39d1 7201 c3 b801000000 c3',
    'limited':'ebfe',
    'vec_sse':'0f58c1 0f59c2 c3',
    'vec_avx':'c5f458c2 c3',
    'vec_short':'c5f058c2 c3',
    'vec_copy':'c5fc1001 c5fc1102 c3',
    'vec_aligned':'0f2801 0f2902 c3',
    'vec_int':'c5f5fec2 c3',
    'memory':'53 4889cb 48895301 488b4301 5b c3'
}
def emit():
    print(LEAF+translate(bytes.fromhex('89c801d083f055c3'),'fixture'))
    print(HEADER)
    for name,raw in cases.items():
        print(compile_body(bytes.fromhex(raw),name))
    # Two routines in one section, with a call backwards and a forward tail jump.
    section=bytes.fromhex('b815000000 c3 cccc e8f3ffffff eb01 cc 01c0 c3')
    print(compile_body(section,'cross_section',0x4000,entry=0x4008))
    from blocks import IMPORTS
    for dll,functions in IMPORTS.items():
        for fn in functions:
            code=b'\xff\x15'+struct.pack('<i',0x2000-0x1006)+b'\xc3'
            print(compile_body(code,'api_'+fn,imports={0x2000:(dll,fn)}))
    for raw in ('ebff','ffe0','e801000000c3','ff1500000000c3','0f05c3','7401c3'):
        try: compile_body(bytes.fromhex(raw),'bad')
        except Unsupported: continue
        raise AssertionError(raw)

if __name__=='__main__':
    emit()
    from pathlib import Path
    print(Path(__file__).with_name("window_checks.c").read_text())
    print(r"""
int orbital_test(void){
    U r[16]={0};r[1]=0xffffffffULL;r[2]=43;
    return fixture(r,0,0,0)&&r[0]==(42^0x55);
}
int flow_test(void){
    B m[128]={0};
    Guest g={.base=4096,.size=128,.mem=m,.budget=50000};
    g.r[4]=4224;
    for(W i=0;i<100;i++){
        g.r[1]=i;
        if(!sum_double(&g)||g.r[0]!=i*(i+1)||g.r[4]!=4224)return 0;
    }
    W edges[]={0,1,0x7fffffff,0x80000000,0xffffffff};
    for(W i=0;i<5;i++)for(W j=0;j<5;j++){
        g.r[1]=edges[i];g.r[2]=edges[j];
        if(!signed_less(&g)||g.r[0]!=((int)edges[i]<(int)edges[j]))return 0;
        if(!unsigned_less(&g)||g.r[0]!=(edges[i]<edges[j]))return 0;
    }
    g.budget=10;
    return !limited(&g)&&!g.budget;
}
int vector_test(void){
    Guest g={.budget=100};
    g.v[0][0]=(V)(F){1,2,3,4};g.v[0][1]=(V){11,12,13,14};
    g.v[1][0]=(V)(F){2,3,4,5};g.v[1][1]=(V)(F){7,8,9,10};
    g.v[2][0]=(V)(F){4,5,6,7};g.v[2][1]=(V)(F){3,4,5,6};
    if(!vec_sse(&g))return 0;
    for(W i=0;i<4;i++)if(((F)g.v[0][0])[i]!=(3+2*i)*(4+i)||g.v[0][1][i]!=11+i)return 0;
    if(!vec_avx(&g))return 0;
    for(W i=0;i<4;i++)if(((F)g.v[0][0])[i]!=6+2*i||((F)g.v[0][1])[i]!=10+2*i)return 0;
    if(!vec_short(&g))return 0;
    for(W i=0;i<4;i++)if(g.v[0][1][i]!=0)return 0;
    g.v[1][0]=(V){0xffffffff,0,1,2};g.v[2][0]=(V){1,2,3,4};
    g.v[1][1]=(V){0,1,2,3};g.v[2][1]=(V){1,2,3,4};
    if(!vec_int(&g))return 0;
    for(W i=0;i<4;i++)if(g.v[0][0][i]!=2*i||g.v[0][1][i]!=2*i+1)return 0;
    return 1;
}
int memory_test(void){
    B m[128]={0};
    Guest g={.base=4096,.size=128,.mem=m,.budget=1000};
    g.r[1]=4096;g.r[2]=0x123456789abcedffULL;g.r[3]=37;g.r[4]=4224;
    if(!memory(&g)||g.r[0]!=g.r[2]||g.r[3]!=37||g.r[4]!=4224||m[1]!=255)return 0;
    g.r[1]=4220;
    if(memory(&g))return 0;
    g.r[4]=4224;g.r[1]=4096;g.r[2]=65;g.r[8]=8;
    if(!api_memset(&g)||m[7]!=65)return 0;
    m[8]=0;
    if(!api_strlen(&g)||g.r[0]!=8)return 0;
    g.r[1]=4112;g.r[2]=4096;
    if(!api_memcpy(&g)||!api_memcmp(&g)||g.r[0])return 0;
    m[0]=66;g.r[1]=4097;
    if(!api_memmove(&g)||m[1]!=66||m[2]!=65)return 0;
    g.r[1]=4095;
    if(api_memcpy(&g))return 0;
    g.r[1]=4223;g.r[8]=~0ULL;
    if(api_memset(&g))return 0;
    for(W i=0;i<32;i++)m[i+1]=(B)i;
    g.r[1]=4097;g.r[2]=4161;
    if(vec_aligned(&g)||!vec_copy(&g))return 0;
    for(W i=0;i<32;i++)if(m[65+i]!=i)return 0;
    g.r[1]=4096;g.r[2]=4160;
    if(!vec_aligned(&g))return 0;
    g.r[2]=4220;
    if(vec_copy(&g))return 0;
    g.r[1]=123;
    return api_SetLastError(&g)&&api_GetLastError(&g)&&g.r[0]==123;
}
""")

    from module_aot import fixture
    print(fixture())
    import services
    services.emit()
    from pathlib import Path
    print(Path(__file__).with_name('loader.h').read_text())
    print(Path(__file__).with_name('loader_checks.c').read_text())
    import graphics
    graphics.emit()

    from blocks import UDP
    from pathlib import Path
    print(Path(__file__).with_name('udp.h').read_text())
    for fn in UDP:
        print(compile_body(bytes.fromhex('ff15fa0f0000c3'),'udp_'+fn,
                           imports={0x2000:('ws2_32.dll',fn)},runtime=True))
    print(Path(__file__).with_name('udp_test.c').read_text())

    print(r'''
int register_test(void){
    B m[32]={255};
    B image[4]={0,0,0,128};
    Guest g={.base=0x3000,.mem=m,.size=32,.image=image,.imageBase=0x2000,.imageSize=4,.budget=500};
    g.r[0]=0x1234ffffULL;g.r[3]=0x123400;g.c=1;
    if(!partial(&g)||g.r[0]!=0x12348100ULL||g.r[2]!=0xffffff80ULL||g.r[3]!=0x123401||!g.c)return 0;
    if(!relative(&g)||g.r[0]!=0x2000||g.r[1]!=0xffffffff80000000ULL)return 0;
    g.r[1]=0x3000;g.r[2]=0xffff000000000022ULL;
    if(!mem_flags(&g)||m[0]!=0||g.r[0]!=0x2001||g.r[2]!=34||!g.z)return 0;
    return mem_flags(&g)&&m[0]==1&&g.r[0]==0x2000&&g.r[2]==g.r[3]&&!g.z;
}
''')

    print(r'''
int graph_test(void){
    if(!module_test())return 0;
    B m[128]={0};
    Guest g={.base=0x1000,.size=sizeof m,.mem=m,.budget=500};
    g.r[4]=0x1070;
    if(!cross_section(&g)||g.r[0]!=42||g.r[4]!=0x1070)return 0;
    g.r[0]=0xc000000000000000ULL;
    if(!rotate(&g)||g.r[0]!=0xe000000000000000ULL||g.r[2]!=~0ULL)return 0;
    g.r[1]=0x1000;g.r[2]=0x1010;m[0]=37;m[20]=55;
    g.v[0][0]=(V){9,9,9,9};g.v[0][1]=(V){12,1,1,1};
    if(!lanes(&g)||m[16]!=37||m[20]||g.v[0][0][2]||g.v[0][1][0]!=12)return 0;
    g.v[0][0]=(V){1,2,3,4};g.v[1][0]=(V){5,6,7,8};
    if(!mix(&g)||g.v[0][1][0]!=12)return 0;
    W want[]={6,2,5,1};
    for(W i=0;i<4;i++)if(g.v[0][0][i]!=want[i])return 0;
    g.v[0][0]=(V)(F){2,3,4,5};g.v[1][0]=(V)(F){7,0,0,0};g.v[2][0]=(V)(F){6,0,0,0};
    if(!scalar_float(&g)||((F)g.v[0][0])[0]!=13||((F)g.v[0][0])[1]!=3)return 0;
    if(undefined_of(&g))return 0;
    g.r[0]=0xffffffc9;g.r[2]=0xffffffff;g.r[1]=7;
    if(!idiv32(&g)||g.r[0]!=0xfffffff9||g.r[2]!=0xfffffffa)return 0;
    g.r[1]=0;
    if(udiv32(&g)||idiv32(&g))return 0;
    g.r[0]=0;g.r[2]=0x80000000;g.r[1]=0xffffffff;
    if(idiv32(&g))return 0;
    g.r[1]=1;
    if(udiv32(&g)||idiv32(&g))return 0;
    g.v[0][0]=(V){0x7fc00000,0,0,0};
    if(to_int(&g))return 0;
    g.v[0][0]=(V){0x4f000000,0,0,0};
    if(to_int(&g))return 0;
    g.v[0][0]=(V)(F){-1.5f,-12.75f,0,0};
    g.v[0][1]=(V){42,43,44,45};
    return to_int(&g)&&g.r[0]==0xffffffff&&shift_pair(&g)&&g.r[0]==~11ULL&&g.v[0][1][0]==42;
}
''')
