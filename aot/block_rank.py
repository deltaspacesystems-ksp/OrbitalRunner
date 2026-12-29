"""Rank what blocks translation, from a completed scan_parts.py cache.
Usage: block_rank.py EXE CACHE_DIR [ROWS]
Counts are units that directly or indirectly depend on a rejected unit. They
overlap, so they do not add up."""
import sys
from collections import defaultdict
rows=int(sys.argv[3]) if len(sys.argv)>3 else 40
sys.argv=[sys.argv[0],sys.argv[1],sys.argv[2],'0']
import scan_parts as sp
from graph import CODES
from iced_x86 import Decoder

if __name__=='__main__':
    done=sp.load()
    text,start,end,roots,iat,_=sp.setup()
    callers=defaultdict(list)
    why=defaultdict(set)
    for pc,r in done.items():
        if isinstance(r[0],str):
            reason=r[0] or CODES.get(r[2],'?')
            if reason=='unlinked import':
                at=r[1]-start
                reason=iat[Decoder(64,text[at:at+15],ip=r[1]).decode().ip_rel_memory_address]
            why[reason].add(pc)
        else:
            for target in r[0]:
                callers[target].append(pc)
                if target not in done:why['outside .text or not scanned'].add(target)
    def blocked(reasons):
        seen=set().union(*(why[k] for k in reasons)) if reasons else set()
        stack=list(seen)
        while stack:
            for pc in callers[stack.pop()]:
                if pc not in seen:
                    seen.add(pc)
                    stack.append(pc)
        return len(seen)
    size={k:blocked([k]) for k in why}
    rank=sorted(why,key=lambda k:-size[k])
    print('blocked now',blocked(rank))
    for n in (1,5,10,20,40,60,100):print('without the top',n,'->',blocked(rank[n:]))
    print('dependent units, rejected units, reason')
    for k in rank[:rows]:print(size[k],len(why[k]),k)
