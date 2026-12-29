"""Check an entire local AOT archive after linking, using a module sample."""
import argparse,json,subprocess,sys,os
from pathlib import Path
from graph import check_tag

def check(tag,profile,linker):
    directory=check_tag(tag)
    sample=check_tag(profile)
    info=json.loads((directory/'manifest.json').read_text())
    if info['sha']!=json.loads((sample/'profile.json').read_text())['sha']:
        raise ValueError('Mismatched image')
    # Structure copies in the dispatcher and USER32 can lower to libc calls.
    # The isolated emulator has no system library. Keep these functions out
    # of module.a so a normal iOS app can use its own libc.
    helpers=directory/'archive_memory.o'
    clang=os.environ.get('AOT_CLANG')
    compiler=[clang,'-target','arm64-apple-ios17'] if clang else [
        str(Path('.tools')/'ziglang'/('zig.exe' if os.name=='nt' else 'zig')),
        'cc','-target','aarch64-ios']
    subprocess.run([*compiler,'-O1','-ffreestanding','-fno-builtin','-fno-stack-protector',
                    '-c',str(Path(__file__).with_name('archive_memory.c')),'-o',str(helpers)],check=True)
    subprocess.run([linker,'-arch','arm64','-platform_version','ios','17.0','17.0',
                    '-dylib','-all_load',str(directory/'module.a'),str(helpers),'-o',str(directory/'link-test.dylib')],check=True)
    passed=set()
    uncertain=set()
    for pattern in ('random','pointers','aligned','zero'):
        subprocess.run([sys.executable,'aot/compare_regions.py','--profile',profile,'--archive',tag,
                        '--pattern',pattern],check=True)
        for key,dest in [('passed',passed),('uncertain',uncertain)]:
            file=key+'-'+pattern+'.json'
            results=json.loads((directory/profile/file).read_text())
            if (sample/file).exists() and results!=json.loads((sample/file).read_text()):
                raise AssertionError('Standalone and linked results differ: '+file)
            dest.update(results)
    clean=passed-uncertain
    if not clean:raise AssertionError('No completed comparisons')
    print(tag,'clean',len(clean),'inconclusive',len(uncertain))

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('archive')
    cli.add_argument('profile')
    cli.add_argument('--linker',default='ld64.lld')
    args=cli.parse_args()
    check(args.archive,args.profile,args.linker)
