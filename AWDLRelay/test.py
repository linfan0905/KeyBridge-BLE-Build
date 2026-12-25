import os, socket, socketserver, subprocess, threading, time, tempfile, pathlib, sys
class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            d=self.request.recv(8192)
            if not d:return
            self.request.sendall(d)
class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        d,s=self.request
        s.sendto(d,self.client_address)
class T(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
class U(socketserver.ThreadingUDPServer):
    allow_reuse_address=True
    daemon_threads=True
servers=[T(('127.0.0.1',19765),TCP),U(('127.0.0.1',19768),UDP)]
for s in servers:threading.Thread(target=s.serve_forever,daemon=True).start()
with tempfile.TemporaryDirectory() as t:
    t=pathlib.Path(t); secret=t/'key';secret.write_text('a'*48);secret.chmod(0o600)
    processes=[]
    def launch(role,key=None):
        logfile=open(t/(role[2:]+str(len(processes))+'.log'),'w+')
        args=[sys.argv[1],role]
        if key:args.append(str(key))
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
    try:
        launch('--relay-test')
        m=launch('--mac-test',secret);g=launch('--guest-test',secret)
        tcp_test();tcp_test();udp_test()
        print('Authenticated TCP multiplexer and UDP passed')
        m.terminate();m.wait(timeout=4)
        time.sleep(1)
        launch('--mac-test',secret)
        tcp_test(25)
        print('Automatic reconnection passed')
        # No real credentials or input: all streams are synthetic.
    finally:
        for p,log in processes:
            if p.poll() is None:p.terminate()
        for p,log in processes:
            try:p.wait(5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
            log.seek(0);print(log.read());log.close()
