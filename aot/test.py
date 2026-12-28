from lift import translate, Unsupported

for rejected in ('90','c3','eb00c3','e800000000c3','ffe0c3','89c8c390','8901c3','83c0017501c3'):
    try:
        translate(bytes.fromhex(rejected),'bad')
    except Unsupported:
        continue
    raise AssertionError(rejected)
assert 'r[0]' in translate(bytes.fromhex('89c8c3'),'basic')
