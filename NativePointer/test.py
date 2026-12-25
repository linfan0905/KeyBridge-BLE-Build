import tempfile,pathlib,subprocess,socket,time,struct,os,hmac,hashlib,sys
with tempfile.TemporaryDirectory() as t:
    t=pathlib.Path(t);k=t/'key';k.write_bytes(os.urandom(32))
    token=t/'token';token.write_text('a'*48)
    logs=[];ps=[]
    def launch(args):
        f=open(t/(str(len(logs))+'.log'),'w+');logs.append(f)
        p=subprocess.Popen([sys.argv[1]]+args,stdout=f,stderr=subprocess.STDOUT);ps.append(p);return p
    host=launch(['--host-test',str(k)])
    m=launch(['--mac-test',str(k),str(token)])
    out=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);out.bind(('127.0.0.1',19768));out.settimeout(.3)
    ctl=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    raw=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sid='vm-test-01'
    def setctl(s):ctl.sendto(s.encode(),('127.0.0.1',19879))
    def cap(x,y):raw.sendto(b'KBP1'+struct.pack('!II',x,y),('127.0.0.1',19878))
    def read():
        d=out.recv(512).decode();body,tag=d.rsplit('|',1)
        assert hmac.compare_digest(tag,hmac.new(b'a'*48,body.encode(),hashlib.sha256).hexdigest())
        k,sid,seq,x,y=body.split('|');assert k=='KBH1'
        return sid,int(seq),int(x),int(y)
    try:
        end=time.monotonic()+20;ok=False;seq=0
        while time.monotonic()<end:
            setctl(sid+'|0.6');cap(500000,700000)
            try:
                s,seq,x,y=read()
                if s==sid and x==500000 and abs(y-833333)<=1:ok=True;break
            except OSError:pass
        assert ok,'Native path did not deliver authenticated source coordinates'
        print('Native host -> encrypted AWDL analogue -> HMAC receiver passed')
        count=0
        for i in range(120):
            if i%20==0:setctl(sid+'|0.6')
            cap(500000+i,500000)
            try:
                s,n,x,y=read()
                if s==sid and n>seq:seq=n;count+=1
            except OSError:pass
            time.sleep(.005)
        assert count>=105,count
        print('Native pointer synthetic',count,'/120')
        setctl('OFF');time.sleep(.7)
        out.setblocking(False)
        try:
            while True:out.recv(512)
        except BlockingIOError:pass
        out.settimeout(.4)
        cap(650000,650000)
        try:out.recv(512);raise AssertionError('OFF forwarded input')
        except socket.timeout:pass
        print('Explicit release prevents movement')
        # Restart Mac with an invalid key; host never sends useful data.
        m.terminate();m.wait(timeout=4);bad=t/'bad';bad.write_bytes(os.urandom(32))
        badp=launch(['--mac-test',str(bad),str(token)])
        end=time.monotonic()+6
        while time.monotonic()<end:
            setctl(sid+'|0.6');cap(500000,600000)
            try:out.recv(512);raise AssertionError('Wrong key accepted')
            except socket.timeout:pass
        print('Wrong key rejected')
    finally:
        for p in ps:
            if p.poll() is None:p.terminate()
        for p in ps:
            try:p.wait(5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.seek(0);print(f.read());f.close()
