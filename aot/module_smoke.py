"""Run only the generated module self-test in an ARM64 emulator."""
import os,subprocess
from pathlib import Path
import lief,unicorn as u
from unicorn import arm64_const as arm
from module_aot import HEADER,fixture

def smoke():
    folder=Path('.local/module-smoke')
    folder.mkdir(exist_ok=True,parents=True)
    src=folder/'test.c'
    obj=folder/'test.o'
    binary=folder/'test.dylib'
    src.write_text(HEADER+fixture()+"""
void *memset(void *p,int c,unsigned long n){
    volatile B *q=p;while(n--)*q++=(B)c;return p;
}
void bzero(void *p,unsigned long n){memset(p,0,n);}
int check(void){return module_test();}
""")
    zig=Path('.tools')/'ziglang'/('zig.exe' if os.name=='nt' else 'zig')
    subprocess.run([str(zig),'cc','-target','aarch64-ios','-O1','-g0','-ffreestanding',
                    '-fno-stack-protector','-c',str(src),'-o',str(obj)],check=True)
    subprocess.run([os.environ.get('AOT_LD64','ld64.lld'),'-arch','arm64','-platform_version','ios',
                    '17.0','17.0','-dylib',str(obj),'-o',str(binary)],check=True)
    image=lief.parse(str(binary))
    code=image.get_segment('__TEXT')
    assert code.virtual_address==0
    cpu=u.Uc(u.UC_ARCH_ARM64,u.UC_MODE_ARM)
    start,stack,stop=0x100000,0x500000,0x600000
    cpu.mem_map(start,code.virtual_size,u.UC_PROT_READ|u.UC_PROT_EXEC)
    cpu.mem_write(start,bytes(code.content))
    cpu.mem_map(stack,stop-stack,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.reg_write(arm.UC_ARM64_REG_SP,stop-16)
    cpu.reg_write(arm.UC_ARM64_REG_LR,stop)
    cpu.emu_start(start+image.get_symbol('_check').value,stop,count=1000000)
    assert cpu.reg_read(arm.UC_ARM64_REG_PC)==stop
    assert cpu.reg_read(arm.UC_ARM64_REG_X0)==1
    print('ARM64 module self-test passed')

if __name__=='__main__':smoke()
