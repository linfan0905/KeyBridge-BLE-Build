from pathlib import Path
import tarfile
root=Path('package').resolve()
work=Path('deb-work').resolve();work.mkdir()
out=Path('out/KBAWDLRelay-iPad-rootful.deb').resolve()
(work/'debian-binary').write_bytes(b'2.0\n')
def tar(path,entries):
    with tarfile.open(path,'w:gz',format=tarfile.USTAR_FORMAT) as t:
        for f,n in entries:
            i=t.gettarinfo(str(f),arcname='./'+n)
            i.uid=i.gid=0;i.uname=i.gname='root'
            if f.is_file():
                with f.open('rb') as h:t.addfile(i,h)
            else:t.addfile(i)
tar(work/'control.tar.gz',[(f,f.name) for f in sorted((root/'DEBIAN').iterdir())])
entries=[f for f in sorted(root.rglob('*')) if not f.is_dir() and 'DEBIAN' not in f.parts]
tar(work/'data.tar.gz',[(f,str(f.relative_to(root))) for f in entries])
names=('debian-binary','control.tar.gz','data.tar.gz')
with out.open('wb') as f:
    f.write(b'!<arch>\n')
    for n in names:
        payload=(work/n).read_bytes()
        header=(f'{n + "/":<16}{0:<12}{0:<6}{0:<6}{0o100644:o}'.ljust(48)+f'{len(payload):<10}'+'\x60\n').encode('ascii')
        assert len(header)==60
        f.write(header);f.write(payload)
        if len(payload)%2:f.write(b'\n')
raw=out.read_bytes();pos=8
assert raw[:8]==b'!<arch>\n' and len(raw)>10000
for n in names:
    h=raw[pos:pos+60];assert len(h)==60 and h[58:60]==b'\x60\n'
    assert h[:16].decode('ascii').strip().rstrip('/')==n
    size=int(h[48:58]);assert raw[pos+60:pos+60+size]==(work/n).read_bytes()
    pos+=60+size+size%2
assert pos==len(raw)
with tarfile.open(work/'data.tar.gz','r:gz') as t:
    exe=t.extractfile('./usr/local/libexec/keybridge-awdl-relay').read()
    assert exe==(root/'usr/local/libexec/keybridge-awdl-relay').read_bytes()
    assert exe[:4]==bytes.fromhex('cffaedfe') and len(exe)>10000
print('DEB verified:',out.name,len(raw),'bytes')
