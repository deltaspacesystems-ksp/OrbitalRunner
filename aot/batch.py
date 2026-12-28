import collections, json, pathlib
from lift import HEADER, translate, Unsupported

out = pathlib.Path('.local')
with (out/'native.c').open('w') as f:
    f.write(HEADER)
    unique = {}
    counts = collections.Counter()
    for path in sorted(out.glob('*.json')):
        data = json.loads(path.read_text())
        ok = 0
        for raw in data['candidates'].values():
            if raw not in unique:
                try:
                    code = translate(bytes.fromhex(raw),'leaf'+str(len(unique)))
                except Unsupported:
                    continue
                f.write(code)
                unique[raw] = len(unique)
            ok += 1
        print(path.stem,ok,'/',len(data['candidates']))
        counts.update(data['stats'])
        counts['accepted'] += ok
    print(counts, len(unique))
    (out/'cases.txt').write_text('\n'.join(unique))
