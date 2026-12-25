import os, socket, socketserver, subprocess, threading, time, tempfile, pathlib, sys, queue, struct, hmac, hashlib, signal
native_q=queue.Queue()
class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            d=self.request.recv(8192)
            if not d:return
            self.request.sendall(d)
class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        d,s=self.request
        if d.startswith((b'KBH1|',b'KBH2|')):native_q.put(d)
        else:s.sendto(d,self.client_address)
class T(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
class U(socketserver.ThreadingUDPServer):
    allow_reuse_address=True
    daemon_threads=True
servers=[T(('127.0.0.1',19765),TCP),U(('127.0.0.1',19768),UDP)]
for s in servers:threading.Thread(target=s.serve_forever,daemon=True).start()
with tempfile.TemporaryDirectory() as t:
    t=pathlib.Path(t); secret=t/'key';secret.write_text('a'*48);secret.chmod(0o600); nk=t/'native';nk.write_bytes(os.urandom(32))
    processes=[]
    def launch(role,key=None,extra=None):
        logfile=open(t/(role[2:]+str(len(processes))+'.log'),'w+')
        args=[sys.argv[1],role]
        if key:args.append(str(key))
        if extra:args.append(str(extra))
        p=subprocess.Popen(args,stdout=logfile,stderr=subprocess.STDOUT)
        processes.append((p,logfile))
        return p
    def tcp_test(timeout=20):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            try:
                with socket.create_connection(('127.0.0.1',19775),1) as c:
                    c.settimeout(1)
                    d=b'echo-through-authenticated-mux'+os.urandom(10000)
                    c.sendall(d);out=b''
                    while len(out)<len(d):
                        packet=c.recv(8192)
                        if not packet:break
                        out+=packet
                    if out==d: return
            except OSError: pass
            time.sleep(.25)
        raise RuntimeError('TCP end-to-end failed')
    def udp_test():
        end=time.monotonic()+12
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as c:
            c.settimeout(.5)
            while time.monotonic()<end:
                d=b'pointer-'+os.urandom(32)
                c.sendto(d,('127.0.0.1',19778))
                try:
                    got,_=c.recvfrom(2048)
                    if got==d:
                        count=0
                        for j in range(120):
                            d=b'p'+bytes([j])+os.urandom(24)
                            c.sendto(d,('127.0.0.1',19778))
                            try:
                                got,_=c.recvfrom(2048)
                                if got==d:count+=1
                            except OSError:pass
                            time.sleep(.004)
                        if count<100: raise RuntimeError('UDP echo too few: '+str(count))
                        print('UDP end-to-end',count,'/120')
                        return
                except OSError:pass
        raise RuntimeError('UDP end-to-end failed')
    def native_test(direct=False):
        ctrl=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);raw=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        sid='vm-native-001';end=time.monotonic()+12
        try:
            while time.monotonic()<end:
                body=(('KBD1|'+sid+'|0.6|0|0|1920|1080|1876502') if direct else (sid+'|0.6')).encode()
                if direct:body+=b'|'+hmac.new(b'a'*48,body,hashlib.sha256).hexdigest().encode()
                ctrl.sendto(body,('127.0.0.1',19979));raw.sendto(b'KBP1'+struct.pack('!II',500000,700000),('127.0.0.1',19978))
                try:d=native_q.get(timeout=.4)
                except queue.Empty:continue
                body,tag=d.decode().rsplit('|',1);assert hmac.compare_digest(tag,hmac.new(b'a'*48,body.encode(),hashlib.sha256).hexdigest())
                k,s,seq,x,y=body.split('|');assert s==sid and int(x)==500000 and abs(int(y)-833333)<=1
                if direct and k=='KBH1':continue
                assert k==('KBH2' if direct else 'KBH1')
                print('Native direct lease validated' if direct else 'Native host path on shared AWDL socket passed');break
            else:raise RuntimeError('Unified native pointer did not arrive')
            if direct:
                time.sleep(.25)
                while not native_q.empty():native_q.get_nowait()
                raw.sendto(b'KBP1'+struct.pack('!II',500000,700000),('127.0.0.1',19978))
                d=native_q.get(timeout=.5);assert d.startswith(b'KBH1|'),d
                print('Expired direct lease falls back to original receiver')
            ctrl.sendto(b'OFF',('127.0.0.1',19979));time.sleep(.7)
            while not native_q.empty():native_q.get_nowait()
            raw.sendto(b'KBP1'+struct.pack('!II',600000,600000),('127.0.0.1',19978))
            try:native_q.get(timeout=.4);raise AssertionError('OFF did not stop native motion')
            except queue.Empty:pass
            print('Native OFF safety passed')
        finally:ctrl.close();raw.close()
    try:
        relay=launch('--relay-test',nk)
        m=launch('--mac-test',secret,nk);g=launch('--guest-test',secret)
        tcp_test();tcp_test();udp_test();native_test()
        print('Authenticated TCP multiplexer and UDP passed')
        with socket.create_connection(('127.0.0.1',19775),2) as c:
            c.settimeout(3)
            c.sendall(b'before-listener-failure');assert c.recv(100)==b'before-listener-failure'
            os.kill(relay.pid,signal.SIGUSR1)
            end=time.monotonic()+8
            while time.monotonic()<end:
                logs=(t/'relay-test0.log').read_text()
                if 'synthetic listener failure' in logs and logs.count('iPad AWDL TCP ready port')>=2:break
                time.sleep(.1)
            else:raise AssertionError('Listener recovery not observed')
            assert relay.poll() is None
            c.sendall(b'after-listener-recovery');assert c.recv(100)==b'after-listener-recovery'
            print('Listener failure recovered without dropping existing authenticated TCP')
        udp_test();native_test();native_test(True)
        m.terminate();m.wait(timeout=4)
        time.sleep(1)
        launch('--mac-test',secret,nk)
        tcp_test(25);native_test()
        print('Automatic reconnection passed')
        # No real credentials or input: all streams are synthetic.
    finally:
        for p,log in processes:
            if p.poll() is None:p.terminate()
        for p,log in processes:
            try:p.wait(5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
            log.seek(0);print(log.read());log.close()
