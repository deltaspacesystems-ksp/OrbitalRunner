"""Local-only PE inventory. Run from repository root with a Steam game directory."""
import collections, json, pathlib, struct, sys
import pefile
from iced_x86 import Decoder, FlowControl as F, OpKind

def survey(path, out):
    pe = pefile.PE(str(path), fast_load=True)
    if pe.FILE_HEADER.Machine != 0x8664:
        return
    base = pe.OPTIONAL_HEADER.ImageBase
    table = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    starts = set()
    if table.Size:
        starts.update(r[0] for r in struct.iter_unpack('<III', pe.get_data(table.VirtualAddress, table.Size)))
    starts.add(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    stats = collections.Counter()
    stats['unwind_entries'] = table.Size // 12
    sections = []
    for section in pe.sections:
        if not section.Characteristics & 0x20000000:
            continue
        data = section.get_data()[:section.Misc_VirtualSize]
        rva = section.VirtualAddress
        sections.append((rva, data))
        stats['executable_bytes'] += len(data)
        for i in Decoder(64, data, ip=base+rva):
            stats['linear_decodes'] += 1
            flow = i.flow_control
            if flow == F.CALL and i.op0_kind == OpKind.NEAR_BRANCH64:
                starts.add(i.near_branch_target - base)
                stats['direct_calls'] += 1
            elif flow in (F.INDIRECT_CALL,F.INDIRECT_BRANCH):
                stats['indirect_transfers'] += 1
            elif i.is_invalid:
                stats['invalid_decodes'] += 1
    candidates = {}
    for start in sorted(starts):
        for rva,data in sections:
            if rva <= start < rva + len(data):
                stats['candidate_entries'] += 1
                offset = start-rva
                for i in Decoder(64,data[offset:offset+96],ip=base+start):
                    if i.flow_control != F.NEXT:
                        if i.flow_control == F.RETURN and i.op_count == 0:
                            candidates[start] = data[offset:i.next_ip-base-rva].hex()
                        break
                break
    stats['short_straight_returns'] = len(candidates)
    print(path.name, dict(stats),flush=True)
    (out/(path.name+'.json')).write_text(json.dumps(dict(stats=stats,candidates=candidates)))
    pe.close()

if __name__ == '__main__':
    root = pathlib.Path(sys.argv[1])
    out = pathlib.Path('.local')
    out.mkdir(exist_ok=True)
    survey(root/'Astro/Binaries/Win64/Astro-Win64-Shipping.exe',out)
    for sub in ['Astro/Binaries','Engine/Binaries']:
        for path in (root/sub).rglob('*.dll'):
            survey(path,out)
