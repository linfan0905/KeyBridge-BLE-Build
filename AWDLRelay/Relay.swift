import Foundation
import Network
import CryptoKit
import Security
import Dispatch
import Darwin

let q = DispatchQueue.main
func log(_ s:String){print(s);fflush(stdout)}
func random(_ n:Int)->Data {var d=Data(count:n);precondition(d.withUnsafeMutableBytes{SecRandomCopyBytes(kSecRandomDefault,n,$0.baseAddress!)}==errSecSuccess);return d}
func be(_ n:UInt64)->Data {var t=n.bigEndian;return withUnsafeBytes(of:&t){Data($0)}}
func num(_ d:Data)->UInt64 {d.reduce(0){($0<<8)|UInt64($1)}}
func tick()->TimeInterval {ProcessInfo.processInfo.systemUptime}
func tcp(_ peer:Bool=false)->NWParameters {let o=NWProtocolTCP.Options();o.noDelay=true;let p=NWParameters(tls:nil,tcp:o);p.includePeerToPeer=peer;return p}
func udp(_ peer:Bool=false)->NWParameters {let p=NWParameters.udp;p.includePeerToPeer=peer;return p}
func path(_ c:NWConnection)->String {c.currentPath?.availableInterfaces.map{$0.name}.joined(separator:",") ?? "-"}
func port(_ p:UInt16)->NWEndpoint.Port {NWEndpoint.Port(rawValue:p)!}
func connection(_ h:String,_ p:UInt16,_ isUDP:Bool=false)->NWConnection {NWConnection(host:NWEndpoint.Host(h),port:port(p),using:isUDP ? udp():tcp())}
func listener(_ p:UInt16?,_ isUDP:Bool,_ peer:Bool=false,_ host:String?=nil)throws->NWListener {
    let x=isUDP ? udp(peer):tcp(peer)
    if let h=host,let p=p {x.requiredLocalEndpoint = .hostPort(host:NWEndpoint.Host(h),port:port(p));return try NWListener(using:x)}
    if let p=p{return try NWListener(using:x,on:port(p))}
    return try NWListener(using:x)
}

final class Framed {
    let c:NWConnection
    var onFrame:((Data)->Void)?,onReady:(()->Void)?,onClose:(()->Void)?
    var closed=false,queued=0,isReady=false
    let requireAWDL:Bool
    init(_ c:NWConnection,awdl:Bool=false){self.c=c;requireAWDL=awdl}
    func start(){
        c.stateUpdateHandler={[weak self] s in guard let x=self,!x.closed else{return};switch s{
        case .ready:
            if x.requireAWDL && !path(x.c).split(separator:",").contains("awdl0"){x.close();return}
            x.isReady=true;log("TCP wire ready path \(path(x.c))");x.onReady?();x.header()
        case .failed(let e):log("TCP wire failed \(e)");x.close()
        case .cancelled:x.close()
        default:break}}
        c.start(queue:q)
        q.asyncAfter(deadline:.now()+8){[weak self] in if let s=self,!s.isReady{s.close()}}
    }
    func close(){guard !closed else{return};closed=true;c.cancel();let cb=onClose;onClose=nil;onFrame=nil;onReady=nil;cb?()}
    func send(_ d:Data){
        guard !closed,d.count>0,d.count<=32768,queued+d.count<=262144 else{close();return}
        var n=UInt32(d.count).bigEndian
        var b=withUnsafeBytes(of:&n){Data($0)};b.append(d);queued+=d.count
        c.send(content:b,completion:.contentProcessed{[weak self] e in guard let x=self else{return};x.queued-=d.count;if e != nil{x.close()}})
    }
    func header(){
        guard !closed else{return}
        c.receive(minimumIncompleteLength:4,maximumLength:4){[weak self] d,_,done,e in
            guard let x=self,!x.closed else{return}
            guard e==nil,!done,let d=d,d.count==4 else{log("TCP wire header closed: \(String(describing:e)) done=\(done) bytes=\(d?.count ?? -1)");x.close();return}
            let n=Int(num(d));guard n>0,n<=32768 else{log("TCP wire invalid length \(n)");x.close();return}
            x.c.receive(minimumIncompleteLength:n,maximumLength:n){[weak x] d,_,done,e in
                guard let x=x,!x.closed else{return}
                guard e==nil,let d=d,d.count==n else{log("TCP wire body ended \(String(describing:e))");x.close();return}
                x.onFrame?(d);if done{x.close()}else{x.header()}
            }
        }
    }
}
final class Raw {
    let c:NWConnection
    var onData:((Data)->Void)?,onClose:(()->Void)?
    var closed=false,queued=0,ready=false
    init(_ c:NWConnection){self.c=c}
    func start(){
        c.stateUpdateHandler={[weak self] s in guard let x=self,!x.closed else{return};switch s{
        case .ready:x.ready=true;x.read()
        case .failed(_),.cancelled:x.close()
        default:break}}
        c.start(queue:q);q.asyncAfter(deadline:.now()+5){[weak self] in if let x=self,!x.ready{x.close()}}
    }
    func read(){
        guard !closed else{return}
        c.receive(minimumIncompleteLength:1,maximumLength:8192){[weak self] d,_,done,e in
            guard let x=self,!x.closed else{return}
            if let d=d,!d.isEmpty{x.onData?(d)}
            if done || e != nil{x.close()}else{x.read()}
        }
    }
    func send(_ d:Data){
        guard !closed,queued+d.count<=262144 else{close();return}
        queued+=d.count;c.send(content:d,completion:.contentProcessed{[weak self] e in guard let x=self else{return};x.queued-=d.count;if e != nil{x.close()}})
    }
    func close(){guard !closed else{return};closed=true;c.cancel();let cb=onClose;onData=nil;onClose=nil;cb?()}
    func finish(){
        guard !closed else{return}
        // Deliver pending bytes before ending a relayed stream.
        onData=nil;onClose=nil
        c.send(content:nil,contentContext:.finalMessage,isComplete:true,completion:.contentProcessed{[self] _ in self.close()})
        q.asyncAfter(deadline:.now()+1){[weak self] in self?.close()}
    }
}
final class Datagram {
    let c:NWConnection
    var onData:((Data)->Void)?,onClose:(()->Void)?
    let requireAWDL:Bool
    var ready=false,closed=false,queued=0,last=tick()
    init(_ c:NWConnection,awdl:Bool=false){self.c=c;requireAWDL=awdl}
    func start(){
        c.stateUpdateHandler={[weak self] s in guard let x=self,!x.closed else{return};switch s {
        case .ready:
            if x.requireAWDL && !path(x.c).split(separator:",").contains("awdl0"){x.close();return}
            x.ready=true;x.read()
        case .failed(_),.cancelled:x.close()
        default:break}}
        c.start(queue:q)
        q.asyncAfter(deadline:.now()+6){[weak self] in if let x=self,!x.ready{x.close()}}
    }
    func read(){guard !closed else{return};c.receiveMessage{[weak self] d,_,_,e in
        guard let x=self,!x.closed else{return};if e != nil{x.close();return}
        if let d=d,!d.isEmpty,d.count<=2048{x.last=tick();x.onData?(d)}
        x.read()
    }}
    func send(_ d:Data){
        // Never accumulate a queue of obsolete pointer positions.
        guard ready,!closed,d.count<=2048,queued<2 else{return}
        queued+=1;c.send(content:d,completion:.contentProcessed{[weak self] e in guard let x=self else{return};x.queued-=1;if e != nil{x.close()}})
    }
    func close(){guard !closed else{return};closed=true;c.cancel();let cb=onClose;onClose=nil;onData=nil;cb?()}
}

let helloTag=Data("KB-AWDL-1".utf8)
enum Fault:Error {case invalid}
final class Secure {
    let wire:Framed,master:SymmetricKey,guest:Bool
    var state=0,cn=Data(),sn=Data(),id=Data(),session:SymmetricKey?
    var tx:UInt64=0,rx:UInt64=0,utx:UInt64=0,urx:UInt64=0,last=tick()
    var ready:Bool {state==3 && !wire.closed}
    var onMessage:((UInt8,UInt64,Data)->Void)?,onReady:(()->Void)?,onClose:(()->Void)?
    var timer:DispatchSourceTimer?
    init(_ w:Framed,_ k:SymmetricKey,_ guest:Bool){wire=w;master=k;self.guest=guest}
    func proof(_ marker:UInt8)->Data {Data(HMAC<SHA256>.authenticationCode(for:helloTag+Data([marker])+cn+sn,using:master))}
    func derive(){
        id=Data(SHA256.hash(data:helloTag+cn+sn))
        session=HKDF<SHA256>.deriveKey(inputKeyMaterial:master,salt:id,info:Data("KeyBridge relay AES-GCM".utf8),outputByteCount:32)
    }
    func start(){
        wire.onFrame={[weak self] d in self?.receive(d)}
        wire.onClose={[weak self] in self?.closed()}
        wire.onReady={[weak self] in guard let x=self,x.guest else{return};x.cn=random(32);x.state=1;x.wire.send(Data([0x11])+x.cn)}
        wire.start()
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now()+1,repeating:1)
        t.setEventHandler{[weak self] in guard let x=self,!x.wire.closed else{return};if tick()-x.last>(x.ready ? 5:15){log("Secure handshake/heartbeat timed out state \(x.state)");x.wire.close();return};if x.ready{x.send(4,0,Data())}}
        t.resume()
    }
    func closed(){timer?.cancel();timer=nil;state=0;session=nil;let cb=onClose;onClose=nil;onReady=nil;onMessage=nil;cb?()}
    func auth(_ d:Data,_ direction:UInt8,_ seq:UInt64,_ isUDP:Bool)throws->Data{
        guard let k=session else{throw Fault.invalid}
        return try AES.GCM.seal(d,using:k,authenticating:id+Data([direction,isUDP ? 1:0])+be(seq)).combined!
    }
    func unseal(_ d:Data,_ direction:UInt8,_ seq:UInt64,_ isUDP:Bool)throws->Data{
        guard let k=session else{throw Fault.invalid}
        return try AES.GCM.open(AES.GCM.SealedBox(combined:d),using:k,authenticating:id+Data([direction,isUDP ? 1:0])+be(seq))
    }
    func receive(_ d:Data){
        do {
            if !ready{
                if !guest && state==0 && d.count==33 && d.first==0x11 {
                    log("Mac received handshake");cn=Data(d.dropFirst());sn=random(32);derive();state=2;wire.send(Data([0x12])+sn+proof(0x12))
                }else if guest && state==1 && d.count==65 && d.first==0x12 {
                    log("Guest received handshake reply");sn=Data(d.dropFirst().prefix(32));guard HMAC<SHA256>.isValidAuthenticationCode(Data(d.suffix(32)),authenticating:helloTag+Data([0x12])+cn+sn,using:master) else{throw Fault.invalid}
                    derive();wire.send(Data([0x13])+proof(0x13));state=3;onReady?()
                }else if !guest && state==2 && d.count==33 && d.first==0x13 {
                    guard HMAC<SHA256>.isValidAuthenticationCode(Data(d.dropFirst()),authenticating:helloTag+Data([0x13])+cn+sn,using:master) else{throw Fault.invalid}
                    state=3;onReady?()
                }else{throw Fault.invalid}
                last=tick();return
            }
            rx+=1
            let plain=try unseal(d,guest ? 2:1,rx,false)
            guard plain.count>=9,let kind=plain.first,(1...5).contains(kind) else{throw Fault.invalid}
            let n=num(Data(plain.dropFirst().prefix(8))),payload=Data(plain.dropFirst(9))
            last=tick()
            if kind==4{send(5,0,Data())}
            else if kind != 5{onMessage?(kind,n,payload)}
        }catch{log("AWDL authentication or framing failed; connection closed");wire.close()}
    }
    func send(_ kind:UInt8,_ n:UInt64,_ payload:Data){
        guard ready,payload.count<=8192 else{return}
        do{tx+=1;wire.send(try auth(Data([kind])+be(n)+payload,guest ? 1:2,tx,false))}catch{wire.close()}
    }
    func sealUDP(_ d:Data)->Data? {
        guard ready,d.count<=512 else{return nil}
        do{utx+=1;return Data([0x31])+be(utx)+(try auth(d,guest ? 1:2,utx,true))}catch{return nil}
    }
    func openUDP(_ d:Data)->Data? {
        guard ready,d.count>=37,d.count<=550,d.first==0x31 else{return nil}
        let n=num(Data(d.dropFirst().prefix(8)));guard n>urx else{return nil}
        guard let result=try? unseal(Data(d.dropFirst(9)),guest ? 2:1,n,true),result.count<=512 else{return nil}
        urx=n;return result
    }
}
final class Finder {
    var browser:NWBrowser?,generation=0
    var busy:Bool {browser != nil}
    func stop(){generation+=1;browser?.cancel();browser=nil}
    func begin(_ isUDP:Bool,_ expected:String?,_ found:@escaping (NWConnection,String)->Void){
        guard !busy else{return}
        let type=isUDP ? "_kbbridge1._udp":"_kbbridge1._tcp"
        let params=isUDP ? udp(true):tcp(true)
        let b=NWBrowser(for:.bonjour(type:type,domain:"local."),using:params);browser=b;generation+=1;let g=generation
        b.stateUpdateHandler={[weak self] s in guard let x=self,x.generation==g else{return};if case .failed=s{x.stop()}}
        b.browseResultsChangedHandler={[weak self] results,_ in
            guard let x=self,x.generation==g else{return}
            let candidates=results.compactMap{r -> (String,String,String,NWInterface)? in
                guard case let .service(n,t,d,_)=r.endpoint,n.hasPrefix("KBBridge-"),expected==nil || n==expected,
                      let i=r.interfaces.first(where:{$0.name=="awdl0"}) else{return nil}
                return(n,t,d,i)
            }
            guard Set(candidates.map{$0.0}).count==1,let (n,t,d,i)=candidates.first else{return}
            let p=isUDP ? udp(true):tcp(true);p.requiredInterface=i
            x.stop();found(NWConnection(to:.service(name:n,type:t,domain:d,interface:i),using:p),n)
        }
        b.start(queue:q)
        q.asyncAfter(deadline:.now()+15){[weak self] in if let x=self,x.generation==g{x.stop()}}
    }
}

struct Ports {
    var relayGuestTCP:UInt16=18865,relayGuestUDP:UInt16=18868
    var relayMacTCP:UInt16?=nil,relayMacUDP:UInt16?=nil
    var localTCP:UInt16=18765,localUDP:UInt16=18768
    var test:Bool=false
    static var testRelay:Ports {var p=Ports();p.relayGuestTCP=19865;p.relayGuestUDP=19868;p.relayMacTCP=19875;p.relayMacUDP=19878;p.test=true;return p}
}
final class Relay {
    let p:Ports
    let service="KBBridge-"+UUID().uuidString.lowercased()
    var listeners:[NWListener]=[],peers:[Bool:Framed]=[:],up:[Bool:Datagram]=[:],pending:[Bool:Data]=[:]
    var timer:DispatchSourceTimer?
    init(_ p:Ports){self.p=p}
    func start() throws {
        for mac in [false,true]{
            for datagram in [false,true]{
                let pt=mac ? (datagram ? p.relayMacUDP:p.relayMacTCP):(datagram ? p.relayGuestUDP:p.relayGuestTCP)
                let l=try listener(pt,datagram,mac && !p.test,p.test ? "127.0.0.1":nil)
                if mac && !p.test{l.service=NWListener.Service(name:service,type:datagram ? "_kbbridge1._udp":"_kbbridge1._tcp",domain:"local.")}
                listeners.append(l)
                l.stateUpdateHandler={s in switch s{case .ready:log("iPad \(mac ? "AWDL":"VM") \(datagram ? "UDP":"TCP") ready port \(l.port?.rawValue ?? 0)");case .failed(let e):log("Listener failed: \(e)");exit(1);default:break}}
                l.newConnectionHandler={[weak self] c in if datagram{self?.acceptUDP(c,mac)}else{self?.acceptTCP(c,mac)}}
                l.start(queue:q)
            }
        }
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now()+1,repeating:1)
        t.setEventHandler{[weak self] in guard let x=self else{return};for d in Array(x.up.values){if tick()-d.last>8{d.close()}}};t.resume()
    }
    func acceptTCP(_ c:NWConnection,_ mac:Bool){
        if peers[mac] != nil{log("Relay TCP duplicate \(mac)");c.cancel();return}
        log("Relay accepted TCP side mac=\(mac)")
        let w=Framed(c,awdl:mac && !p.test);peers[mac]=w
        w.onFrame={[weak self,weak w] d in guard let x=self,x.peers[mac]===w else{return}
            if let other=x.peers[!mac]{other.send(d)}
            else if x.pending[mac]==nil,d.count<=65{x.pending[mac]=d;log("Relay awaiting other peer")}
            else{w?.close()}
        }
        w.onClose={[weak self,weak w] in guard let x=self,x.peers[mac]===w else{return}
            x.peers.removeValue(forKey:mac);x.pending.removeAll();let old=x.up;x.up.removeAll();for d in old.values{d.close()}
            if let other=x.peers.removeValue(forKey:!mac){other.close()}
        }
        w.start()
        if let d=pending.removeValue(forKey:!mac){w.send(d)}
    }
    func acceptUDP(_ c:NWConnection,_ mac:Bool){
        if let old=up[mac],tick()-old.last<3{c.cancel();return}
        up[mac]?.close()
        let u=Datagram(c,awdl:mac && !p.test);up[mac]=u
        u.onData={[weak self,weak u] d in guard let x=self,x.up[mac]===u else{return}
            if d != Data([0]) {x.up[!mac]?.send(d)}
        }
        u.onClose={[weak self,weak u] in if let x=self,x.up[mac]===u{x.up.removeValue(forKey:mac)}}
        u.start()
    }
}

final class Endpoint {
    let guest:Bool,p:Ports,ip:String,secret:SymmetricKey
    var tcpFinder=Finder(),udpFinder=Finder(),link:Secure?,tunnelUDP:Datagram?,localUDP:Datagram?
    var tcpListener:NWListener?,udpListener:NWListener?,streams:[UInt64:Raw]=[:],next:UInt64=1
    var service:String?,timer:DispatchSourceTimer?
    var nextTCP=0.0,nextUDP=0.0
    init(_ guest:Bool,_ p:Ports,_ ip:String,_ key:SymmetricKey){self.guest=guest;self.p=p;self.ip=ip;secret=key}
    func start() throws {
        if guest{
            tcpListener=try listener(p.localTCP,false,false,"127.0.0.1")
            udpListener=try listener(p.localUDP,true,false,"127.0.0.1")
            tcpListener?.newConnectionHandler={[weak self] c in self?.acceptLocal(c)}
            udpListener?.newConnectionHandler={[weak self] c in self?.acceptLocalUDP(c)}
            for l in [tcpListener,udpListener].compactMap({$0}){
                l.stateUpdateHandler={s in switch s{case .ready:log("VM local listener ready");case .failed(let e):log("VM local listener failed: \(e)");exit(1);default:break}}
                l.start(queue:q)
            }
        }
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now(),repeating:1)
        t.setEventHandler{[weak self] in self?.maintain()};t.resume()
    }
    func maintain(){
        let t=tick()
        if link==nil && t>=nextTCP {
            nextTCP=t+2
            if guest{connectTCP(connection(ip,p.relayGuestTCP),nil)}
            else if p.test{connectTCP(connection("127.0.0.1",p.relayMacTCP!),nil)}
            else{tcpFinder.begin(false,nil){[weak self] c,n in self?.connectTCP(c,n)}}
        }
        if link?.ready==true, tunnelUDP==nil, t>=nextUDP{
            nextUDP=t+2
            if guest{connectUDP(connection(ip,p.relayGuestUDP,true))}
            else if p.test{connectUDP(connection("127.0.0.1",p.relayMacUDP!,true))}
            else if let n=service{udpFinder.begin(true,n){[weak self] c,_ in self?.connectUDP(c)}}
        }
        tunnelUDP?.send(Data([0]))
    }
    func connectTCP(_ c:NWConnection,_ n:String?){
        guard link==nil else{c.cancel();return}
        service=n;let s=Secure(Framed(c,awdl:!guest && !p.test),secret,guest);link=s
        s.onMessage={[weak self,weak s] k,n,d in guard let x=self,x.link===s else{return};x.message(k,n,d)}
        s.onReady={[weak self] in guard let x=self else{return};log(x.guest ? "Authenticated AWDL relay connected":"Authenticated Mac AWDL connected");x.nextUDP=0;x.maintain()}
        s.onClose={[weak self,weak s] in guard let x=self,x.link===s else{return};x.link=nil;x.service=nil;x.udpFinder.stop();x.tunnelUDP?.close();x.tunnelUDP=nil
            let old=x.streams;x.streams.removeAll();for a in old.values{a.close()};x.localUDP?.close();x.localUDP=nil
            log("Relay disconnected; old streams released");x.nextTCP=tick()+1
        }
        s.start()
    }
    func connectUDP(_ c:NWConnection){
        guard tunnelUDP==nil,link?.ready==true else{c.cancel();return}
        let u=Datagram(c,awdl:!guest && !p.test);tunnelUDP=u
        u.onData={[weak self,weak u] d in guard let x=self,x.tunnelUDP===u,let plain=x.link?.openUDP(d) else{return};if !x.guest && x.localUDP==nil{x.openMacUDP()};x.localUDP?.send(plain)}
        u.onClose={[weak self,weak u] in if let x=self,x.tunnelUDP===u{x.tunnelUDP=nil;x.nextUDP=tick()+1}}
        u.start()
    }
    func openMacUDP(){
        let u=Datagram(connection("127.0.0.1",p.localUDP,true));localUDP=u
        u.onData={[weak self,weak u] d in if let x=self,x.localUDP===u,let out=x.link?.sealUDP(d){x.tunnelUDP?.send(out)}}
        u.onClose={[weak self,weak u] in if let x=self,x.localUDP===u{x.localUDP=nil}}
        u.start()
    }
    func acceptLocalUDP(_ c:NWConnection){
        guard link?.ready==true else{c.cancel();return}
        localUDP?.close();let u=Datagram(c);localUDP=u
        u.onData={[weak self,weak u] d in if let x=self,x.localUDP===u,let out=x.link?.sealUDP(d){x.tunnelUDP?.send(out)}}
        u.onClose={[weak self,weak u] in if let x=self,x.localUDP===u{x.localUDP=nil}}
        u.start()
    }
    func acceptLocal(_ c:NWConnection){
        guard let s=link,s.ready,streams.count<8 else{c.cancel();return}
        let id=next;next+=1;s.send(1,id,Data());addStream(c,id)
    }
    func addStream(_ c:NWConnection,_ id:UInt64){
        let a=Raw(c);streams[id]=a
        a.onData={[weak self,weak a] d in if let x=self,x.streams[id]===a{x.link?.send(2,id,d)}}
        a.onClose={[weak self,weak a] in if let x=self,x.streams[id]===a{x.streams.removeValue(forKey:id);x.link?.send(3,id,Data())}}
        a.start()
    }
    func message(_ k:UInt8,_ n:UInt64,_ d:Data){
        switch k{
        case 1:
            guard !guest,n>0,d.isEmpty,streams[n]==nil,streams.count<8 else{link?.wire.close();return}
            addStream(connection("127.0.0.1",p.localTCP),n)
        case 2:if !d.isEmpty{streams[n]?.send(d)}
        case 3:if let s=streams.removeValue(forKey:n){s.finish()}
        default:break
        }
    }
}

@main struct Main {
    static func main(){
        let a=Array(CommandLine.arguments.dropFirst())
        do{
            if a==["--version"]{log("KeyBridge AWDL relay 1.0");return}
            if a==["--relay"] || a==["--relay-test"] {
                let r=Relay(a.last=="--relay-test" ? .testRelay : Ports());try r.start();withExtendedLifetime(r){dispatchMain()}
            }
            #if os(macOS)
            guard a.count>=2,["--mac","--guest","--mac-test","--guest-test"].contains(a[0]) else{throw Fault.invalid}
            let guest=a[0].hasPrefix("--guest")
            let test=a[0].hasSuffix("-test")
            let secret=try String(contentsOfFile:a[1],encoding:.utf8).trimmingCharacters(in:.whitespacesAndNewlines)
            guard secret.count==48,secret.allSatisfy({"0123456789abcdefABCDEF".contains($0)}) else{throw Fault.invalid}
            let k=SymmetricKey(data:Data(SHA256.hash(data:Data(("KeyBridgeAWDL1:"+secret.lowercased()).utf8))))
            var p=test ? Ports.testRelay : Ports()
            if test{p.localTCP=guest ? 19775:19765;p.localUDP=guest ? 19778:19768}
            let ip=guest ? (a.count>2 ? a[2]:(test ? "127.0.0.1":"192.168.64.1")):"127.0.0.1"
            let e=Endpoint(guest,p,ip,k);try e.start();withExtendedLifetime(e){dispatchMain()}
            #else
            throw Fault.invalid
            #endif
        }catch{log("AWDL service startup failed: \(error)");exit(1)}
    }
}
