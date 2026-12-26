import Foundation
import Network
import CryptoKit
import Security
import Dispatch
import Darwin
#if os(macOS)
import CoreGraphics
#endif

let q = DispatchQueue.main
// Dedicated lane owns every iPad UDP socket and the native source, separate
// from the TCP/Bonjour/control queue. Its mutable state never crosses queues.
let pointerQ = DispatchQueue(label:"local.keybridge.pointer",qos:.userInteractive)
func log(_ s:String){print("\(Date()) \(s)");fflush(stdout)}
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
    let requireAWDL:Bool,role:String
    init(_ c:NWConnection,awdl:Bool=false,role:String="endpoint"){self.c=c;requireAWDL=awdl;self.role=role}
    func start(){
        c.stateUpdateHandler={[weak self] s in guard let x=self,!x.closed else{return};switch s{
        case .ready:
            if x.requireAWDL && !path(x.c).split(separator:",").contains("awdl0"){x.close();return}
            x.isReady=true;log("TCP wire ready path \(path(x.c))");x.onReady?();x.header()
        case .failed(let e):log("TCP wire failed [\(x.role)] \(e)");x.close()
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
            guard e==nil,!done,let d=d,d.count==4 else{log("TCP wire header closed [\(x.role)]: \(String(describing:e)) done=\(done) bytes=\(d?.count ?? -1)");x.close();return}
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
    let requireAWDL:Bool, owner:DispatchQueue
    var ready=false,closed=false,queued=0,last=tick()
    init(_ c:NWConnection,awdl:Bool=false,owner:DispatchQueue=q){self.c=c;requireAWDL=awdl;self.owner=owner}
    func start(){
        c.stateUpdateHandler={[weak self] s in guard let x=self,!x.closed else{return};switch s {
        case .ready:
            if x.requireAWDL && !path(x.c).split(separator:",").contains("awdl0"){x.close();return}
            x.ready=true;x.read()
        case .failed(_),.cancelled:x.close()
        default:break}}
        c.start(queue:owner)
        owner.asyncAfter(deadline:.now()+6){[weak self] in if let x=self,!x.ready{x.close()}}
    }
    func read(){guard !closed else{return};c.receiveMessage{[weak self] d,_,_,e in
        guard let x=self,!x.closed else{return};if e != nil{x.close();return}
        if let d=d,!d.isEmpty,d.count<=2048{x.last=tick();x.onData?(d)}
        x.read()
    }}
    var canSend:Bool{ready && !closed && queued<2}
    @discardableResult func send(_ d:Data)->Bool{
        // Never accumulate a queue of obsolete pointer positions.
        guard canSend,d.count<=2048 else{return false}
        queued+=1;c.send(content:d,completion:.contentProcessed{[weak self] e in guard let x=self else{return};x.queued-=1;if e != nil{x.close()}});return true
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
    var directMacTCP:UInt16=18875,directMacUDP:UInt16=18876
    var localTCP:UInt16=18765,localUDP:UInt16=18768
    var test:Bool=false
    static var testRelay:Ports {var p=Ports();p.relayGuestTCP=19865;p.relayGuestUDP=19868;p.relayMacTCP=19875;p.relayMacUDP=19878;p.directMacTCP=19885;p.directMacUDP=19886;p.test=true;return p}
}

let nativeMagic=Data("KBN1".utf8),nativeRawMagic=Data("KBP1".utf8),nativeFastMagic=Data("KBP2".utf8)
func monotonicNS()->UInt64{var t=timespec();clock_gettime(CLOCK_MONOTONIC,&t);return UInt64(t.tv_sec)*1000000000+UInt64(t.tv_nsec)}
struct PointerTiming {
    var count=0,early=0,legacy=0,source20=0,source100=0,received20=0,received100=0,queue20=0,coalesced=0,congested=0
    var lastSource:UInt64=0,lastReceive:UInt64=0,sourceMax=0.0,receiveMax=0.0,queueMax=0.0,window=tick()
    mutating func note(_ capture:UInt64?,_ source:UInt64,_ now:UInt64){
        count+=1;if source==1{early+=1};if capture==nil{legacy+=1}
        // Longer idle periods are not interpreted as movement stalls.
        if lastReceive>0,now>=lastReceive{let d=Double(now-lastReceive)/1e6;if d<=1000{if d>20{received20+=1};if d>100{received100+=1};receiveMax=max(receiveMax,d)}}
        lastReceive=now
        if let cap=capture,cap<=now{
            let delay=Double(now-cap)/1e6;queueMax=max(queueMax,delay);if delay>20{queue20+=1}
            if lastSource>0,cap>=lastSource{let d=Double(cap-lastSource)/1e6;if d<=1000{if d>20{source20+=1};if d>100{source100+=1};sourceMax=max(sourceMax,d)}}
            lastSource=cap
        }
    }
    mutating func report(force:Bool=false){
        guard force || tick()-window>=15 else{return}
        if count>0{
            log(String(format:"Pointer timing count=%d early=%d legacy=%d source>20=%d source>100=%d sourceMax=%.1fms raw>20=%d raw>100=%d rawMax=%.1fms queue>20=%d queueMax=%.1fms coalesced=%d congestion=%d",count,early,legacy,source20,source100,sourceMax,received20,received100,receiveMax,queue20,queueMax,coalesced,congested))
        }
        self=PointerTiming()
    }
}
func nativeHMAC(_ key:SymmetricKey,_ d:Data)->Data{Data(HMAC<SHA256>.authenticationCode(for:d,using:key))}
func nativeHex(_ d:Data)->String{d.map{String(format:"%02x",$0)}.joined()}
func nativeKey(_ path:String)->SymmetricKey?{guard let d=try? Data(contentsOf:URL(fileURLWithPath:path)),d.count==32 else{return nil};return SymmetricKey(data:d)}
func nativeSID(_ s:String)->Bool{!s.isEmpty && s.count<=100 && s.utf8.allSatisfy{($0>=48 && $0<=57)||($0>=65 && $0<=90)||($0>=97 && $0<=122)||$0==45}}
func nativeControl(_ d:Data)->(String,Double)?{
    guard d.count<=150,let s=String(data:d,encoding:.utf8) else{return nil}
    let f=s.split(separator:"|",omittingEmptySubsequences:false)
    guard f.count==2,nativeSID(String(f[0])),let a=Double(f[1]),a.isFinite,a>=0.3,a<=1 else{return nil}
    return(String(f[0]),a)
}
final class MuxCrypto {
    let key:SymmetricKey,nonce:Data,challenge:Data,toHost:Bool
    var tx:UInt64=0,rx:UInt64=0
    init(_ k:SymmetricKey,_ n:Data,_ c:Data,_ toHost:Bool){key=k;nonce=n;challenge=c;self.toHost=toHost}
    func seal(_ plain:Data)->Data?{
        tx+=1;let h=nativeMagic+Data([toHost ? 3:4])+be(tx)
        guard let b=try? AES.GCM.seal(plain,using:key,authenticating:nonce+challenge+h),let d=b.combined else{return nil};return h+d
    }
    func open(_ d:Data)->Data?{
        guard d.count>=41,d.prefix(4)==nativeMagic,d[4]==(toHost ? 4:3) else{return nil}
        let h=Data(d.prefix(13)),n=num(Data(h.suffix(8)))
        guard n>rx,let b=try? AES.GCM.SealedBox(combined:Data(d.dropFirst(13))),
              let plain=try? AES.GCM.open(b,using:key,authenticating:nonce+challenge+h) else{return nil};rx=n;return plain
    }
}
final class NativeHostMux{
    let key:SymmetricKey,test:Bool
    var output:((Data)->Bool)?,canOutput:(()->Bool)?
    var pending:Data?,pendingAt=0.0,flushScheduled=false,generation=0
    var timing=PointerTiming()
    var listenerRaw:NWListener?,rawPeer:Datagram?,cipher:MuxCrypto?
    var nonce=Data(),challenge=Data(),sid="",area=0.6,lastControl=0.0,active=false
    let activePath="/var/mobile/Library/Application Support/KeyBridgeNative/active"
    let fastPath="/var/mobile/Library/Application Support/KeyBridgeNative/fast-v13"
    init(_ key:SymmetricKey,_ test:Bool){self.key=key;self.test=test}
    func setActive(_ v:Bool){
        guard active != v else{return};active=v
        if !v{pending=nil;generation+=1;flushScheduled=false;timing.report(force:true)}
        if !test{if v{_ = FileManager.default.createFile(atPath:activePath,contents:Data(),attributes:[.posixPermissions:0o600])}else{try? FileManager.default.removeItem(atPath:activePath)}}
    }
    func start()throws{
        if !test{
            try? FileManager.default.removeItem(atPath:activePath)
            _ = FileManager.default.createFile(atPath:fastPath,contents:Data(),attributes:[.posixPermissions:0o644])
        }
        let l=try listener(test ? 19978:18878,true,false,"127.0.0.1");listenerRaw=l
        l.newConnectionHandler={[weak self] n in self?.accept(n)}
        l.stateUpdateHandler={[weak self] state in switch state{
        case .ready:log("Unified native capture listener ready")
        case .failed(let e):self?.reset();log("Native capture unavailable; existing AWDL remains: \(e)")
        default:break}}
        l.start(queue:pointerQ)
    }
    func reset(){cipher=nil;sid="";setActive(false)}
    func maintain(){if active && tick()-lastControl>2{sid="";setActive(false)};timing.report()}
    func input(_ d:Data){
        if d.count==21,d.prefix(5)==nativeMagic+Data([1]){
            let n=Data(d.suffix(16))
            if cipher==nil || n != nonce{nonce=n;challenge=random(16);cipher=MuxCrypto(key,nonce,challenge,false);sid="";setActive(false)}
            let h=nativeMagic+Data([2])+nonce+challenge;output?(h+nativeHMAC(key,h));return
        }
        guard let c=cipher,let data=c.open(d) else{return}
        if data==Data("OFF".utf8){sid="";setActive(false)}
        else if let v=nativeControl(data){if sid != v.0{pending=nil;generation+=1;flushScheduled=false};sid=v.0;area=v.1;lastControl=tick();setActive(true)}
        else{sid="";setActive(false)}
        if let d=c.seal(Data("ACK".utf8)){output?(d)}
    }
    func accept(_ n:NWConnection){
        rawPeer?.close();let u=Datagram(n,owner:pointerQ);rawPeer=u
        u.onData={[weak self,weak u] d in if let x=self,x.rawPeer===u{x.raw(d)}}
        u.onClose={[weak self,weak u] in if let x=self,x.rawPeer===u{x.rawPeer=nil}}
        u.start()
    }
    func scheduleFlush(_ delay:Double){
        guard !flushScheduled else{return}
        flushScheduled=true;let g=generation
        pointerQ.asyncAfter(deadline:.now()+delay){[weak self] in
            guard let x=self,x.generation==g else{return}
            x.flushScheduled=false;x.flush()
        }
    }
    func flush(){
        guard active,tick()-lastControl<2,let c=cipher,let plain=pending else{pending=nil;return}
        // Keep only the newest absolute position during a short send stall.
        // Never replay a long queue of outdated mouse positions.
        guard tick()-pendingAt<0.5 else{pending=nil;return}
        guard canOutput?()==true else{timing.congested+=1;scheduleFlush(0.004);return}
        pending=nil
        if let b=c.seal(plain),output?(b) != true{
            pending=plain;timing.congested+=1;scheduleFlush(0.004)
        }
    }
    func raw(_ d:Data){
        guard active,tick()-lastControl<2,cipher != nil else{return}
        let fast=d.count==28 && d.prefix(4)==nativeFastMagic
        guard fast || (d.count==12 && d.prefix(4)==nativeRawMagic) else{return}
        let x=num(Data(d.dropFirst(4).prefix(4))),y=num(Data(d.dropFirst(8).prefix(4)))
        guard x<=1000000,y<=1000000 else{return}
        let now=monotonicNS()
        let capture:UInt64?=fast ? num(Data(d.dropFirst(12).prefix(8))):nil
        let source=fast ? num(Data(d.suffix(4))):0
        timing.note(capture,source,now)
        func mapped(_ v:UInt64)->Int{Int((max(0,min(1,(Double(v)/1000000-(1-area)/2)/area))*1000000).rounded())}
        if pending != nil{timing.coalesced+=1}
        pending=Data("\(sid)|\(mapped(x))|\(mapped(y))".utf8);pendingAt=tick()
        // Compress belated local bursts in a 2ms window; live input is sent immediately.
        if let cap=capture,cap<=now,now-cap>25_000_000{scheduleFlush(0.002)}else{flush()}
    }
}
final class NativeMacMux{
    let key:SymmetricKey,token:SymmetricKey,p:Ports
    var output:((Data)->Void)?,onStall:(()->Void)?
    var ctrl:NWListener?,ctrlPeer:Datagram?,toReceiver:Datagram?
    var cipher:MuxCrypto?,nonce=Data(),activePath=false,lastReply=0.0,lastLocal=0.0
    var sid="",area=0.6,sequence=UInt64(Date().timeIntervalSince1970*1000000)
    var directFrame:(Double,Double,Double,Double,Int64)?,directAt=0.0
    var lastPermissionCheck = -10.0,postPermission=false,requestedPermission=false,directAnnounced=false
    var timer:DispatchSourceTimer?
    init(_ k:SymmetricKey,_ t:SymmetricKey,_ p:Ports){key=k;token=t;self.p=p}
    func start()throws{
        let l=try listener(p.test ? 19979:18879,true,false,"127.0.0.1");ctrl=l
        l.newConnectionHandler={[weak self] n in self?.accept(n)}
        l.stateUpdateHandler={s in switch s{
        case .ready:log("Unified native control listener ready")
        case .failed(let e):log("Native control unavailable; existing AWDL remains: \(e)")
        default:break}}
        l.start(queue:q)
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now(),repeating:.milliseconds(300));t.setEventHandler{[weak self] in self?.maintain()};t.resume()
    }
    func begin(){activePath=true;nonce=random(16);cipher=nil;lastReply=tick()}
    func reset(){activePath=false;cipher=nil;directFrame=nil;directAnnounced=false}
    func accept(_ n:NWConnection){
        ctrlPeer?.close();let u=Datagram(n);ctrlPeer=u
        u.onData={[weak self,weak u] d in guard let x=self,x.ctrlPeer===u else{return};x.localControl(d)}
        u.onClose={[weak self,weak u] in if let x=self,x.ctrlPeer===u{x.ctrlPeer=nil;x.sid="";x.lastLocal=0;x.directFrame=nil}}
        u.start()
    }
    func localControl(_ d:Data){
        directFrame=nil
        if let s=String(data:d,encoding:.utf8),s.hasPrefix("KBD1|"),s.utf8.count<=400 {
            let f=s.split(separator:"|",omittingEmptySubsequences:false)
            guard f.count==9,let v=nativeControl(Data((String(f[1])+"|"+String(f[2])).utf8)),
                  let x=Double(f[3]),let y=Double(f[4]),let w=Double(f[5]),let h=Double(f[6]),let marker=Int64(f[7]),
                  [x,y,w,h].allSatisfy({$0.isFinite}),abs(x)<100000,abs(y)<100000,w>1,h>1,w<=32768,h<=32768,marker==1876502 else{return}
            let body=f.dropLast().joined(separator:"|")
            guard f[8]==nativeHex(nativeHMAC(token,Data(body.utf8))) else{return}
            sid=v.0;area=v.1;lastLocal=tick();directAt=lastLocal;directFrame=(x,y,w,h,marker)
        }else if let v=nativeControl(d){sid=v.0;area=v.1;lastLocal=tick()}
        else{sid="";lastLocal=0}
    }
    func postDirect(_ x:Int,_ y:Int)->Bool{
        guard let f=directFrame,tick()-directAt<0.18 else{return false}
        if p.test{return true}
        #if os(macOS)
        if tick()-lastPermissionCheck>1{
            lastPermissionCheck=tick();postPermission=CGPreflightPostEventAccess()
            if !postPermission && !requestedPermission{
                requestedPermission=true
                log("Native direct pointer needs Accessibility authorization; existing Hammerspoon path remains available")
                _=CGRequestPostEventAccess()
            }
        }
        guard postPermission else{return false}
        let pressed=CGEventSource.buttonState(.combinedSessionState,button:.left) || CGEventSource.buttonState(.combinedSessionState,button:.right) || CGEventSource.buttonState(.combinedSessionState,button:.center)
        let blocked:CGEventFlags=[.maskCommand,.maskShift,.maskAlternate,.maskControl,.maskSecondaryFn]
        guard !pressed,CGEventSource.flagsState(.combinedSessionState).intersection(blocked).isEmpty else{return false}
        let pt=CGPoint(x:f.0+Double(x)/1000000*(f.2-1),y:f.1+Double(y)/1000000*(f.3-1))
        guard let e=CGEvent(mouseEventSource:nil,mouseType:.mouseMoved,mouseCursorPosition:pt,mouseButton:.left) else{return false}
        e.flags=[];e.setIntegerValueField(.eventSourceUserData,value:f.4);e.post(tap:.cghidEventTap)
        if !directAnnounced{directAnnounced=true;log("Native direct CoreGraphics pointer active")}
        return true
        #else
        return false
        #endif
    }
    func maintain(){
        if toReceiver==nil || toReceiver?.closed==true{toReceiver=Datagram(connection("127.0.0.1",p.localUDP,true));toReceiver?.start()}
        guard activePath else{return}
        if tick()-lastReply>3.5{
            log("Native UDP authenticated heartbeat expired; recovering this path only")
            if let cb=onStall{cb();return}
            nonce=random(16);cipher=nil;lastReply=tick()
        }
        if let c=cipher{
            let v=tick()-lastLocal<1.1 && !sid.isEmpty ? "\(sid)|\(area)":"OFF"
            if let d=c.seal(Data(v.utf8)){output?(d)}
        }else{output?(nativeMagic+Data([1])+nonce)}
    }
    func input(_ d:Data){
        guard activePath else{return}
        if cipher==nil,d.count==69,d.prefix(5)==nativeMagic+Data([2]),Data(d.dropFirst(5).prefix(16))==nonce{
            let h=Data(d.prefix(37)),c=Data(h.suffix(16))
            guard HMAC<SHA256>.isValidAuthenticationCode(Data(d.suffix(32)),authenticating:h,using:key) else{return}
            cipher=MuxCrypto(key,nonce,c,true);lastReply=tick();log("Unified native pointer authenticated on existing AWDL");return
        }
        guard let c=cipher,let data=c.open(d) else{return};lastReply=tick()
        if data==Data("ACK".utf8){return}
        guard tick()-lastLocal<1.1,!sid.isEmpty,let s=String(data:data,encoding:.utf8) else{return}
        let f=s.split(separator:"|",omittingEmptySubsequences:false)
        guard f.count==3,f[0]==sid,let x=Int(f[1]),let y=Int(f[2]),x>=0,x<=1000000,y>=0,y<=1000000 else{return}
        sequence+=1;let kind=postDirect(x,y) ? "KBH2":"KBH1";let body="\(kind)|\(sid)|\(sequence)|\(x)|\(y)"
        toReceiver?.send(Data((body+"|"+nativeHex(nativeHMAC(token,Data(body.utf8)))).utf8))
    }
}

final class RelayDatagrams {
    let p:Ports,nativePair:SymmetricKey?
    var up:[Bool:Datagram]=[:],nativeHost:NativeHostMux?,timer:DispatchSourceTimer?
    init(_ p:Ports,_ pair:SymmetricKey?){self.p=p;nativePair=pair}
    func start(){
        if let k=nativePair{do{
            let h=NativeHostMux(k,p.test)
            h.canOutput={[weak self] in self?.up[true]?.canSend ?? false}
            h.output={[weak self] d in self?.up[true]?.send(d) ?? false}
            try h.start();nativeHost=h
        }catch{log("Native side unavailable; existing relay remains: \(error)")}}
        let t=DispatchSource.makeTimerSource(queue:pointerQ);timer=t;t.schedule(deadline:.now()+1,repeating:1)
        t.setEventHandler{[weak self] in guard let x=self else{return};x.nativeHost?.maintain();for d in Array(x.up.values){if tick()-d.last>8{d.close()}}};t.resume()
        log("Dedicated high-priority iPad UDP lane ready")
    }
    func resetGuest(){
        // The ordinary guest UDP cipher is tied to the guest TCP handshake.
        // Native Mac UDP has its own authenticated cipher and short control lease.
        // Preserve it even when either TCP endpoint has to reauthenticate.
        up.removeValue(forKey:false)?.close()
        if up[true] != nil{log("TCP reset: preserving independently authenticated native UDP")}
    }
    func accept(_ c:NWConnection,_ mac:Bool){
        if let old=up[mac],tick()-old.last<3{c.cancel();return}
        up[mac]?.close();if mac{nativeHost?.reset()}
        let u=Datagram(c,awdl:mac && !p.test,owner:pointerQ);up[mac]=u
        u.onData={[weak self,weak u] d in guard let x=self,x.up[mac]===u else{return}
            if d.prefix(4)==nativeMagic{if mac{x.nativeHost?.input(d)};return}
            if d != Data([0]) {x.up[!mac]?.send(d)}
        }
        u.onClose={[weak self,weak u] in if let x=self,x.up[mac]===u{x.up.removeValue(forKey:mac);if mac{x.nativeHost?.reset()}}}
        u.start()
    }
}

final class Relay {
    let p:Ports
    let service="KBBridge-"+UUID().uuidString.lowercased()
    var listeners:[Int:NWListener]=[:],retryCounts:[Int:Int]=[:],peers:[Bool:Framed]=[:],pending:[Bool:Data]=[:]
    var recoveryTest:DispatchSourceSignal?,stallTest:DispatchSourceSignal?
    let datagrams:RelayDatagrams
    init(_ p:Ports,_ pair:SymmetricKey?=nil){self.p=p;datagrams=RelayDatagrams(p,pair)}
    func start() throws {
        pointerQ.sync{datagrams.start()}
        for i in 0..<6{startListener(i)}
        if p.test {
            signal(SIGUSR1,SIG_IGN)
            let t=DispatchSource.makeSignalSource(signal:SIGUSR1,queue:q);recoveryTest=t
            t.setEventHandler{[weak self] in
                guard let x=self,let l=x.listeners[2] else{return}
                x.recoverListener(2,l,"synthetic listener failure")
            };t.resume()
            #if os(macOS)
            signal(SIGUSR2,SIG_IGN)
            let st=DispatchSource.makeSignalSource(signal:SIGUSR2,queue:q);stallTest=st
            st.setEventHandler{log("Synthetic TCP-lane stall started");Thread.sleep(forTimeInterval:0.45);log("Synthetic TCP-lane stall ended")};st.resume()
            #endif
        }
    }
    // Recover only that listening socket, retaining accepted peers and the native authentication state.
    func label(_ i:Int)->String{"iPad "+(i>=4 ? "AWDL direct":i>=2 ? "AWDL":"VM")+" "+(i%2==1 ? "UDP":"TCP")}
    func retryListener(_ i:Int){
        let count=(retryCounts[i] ?? 0)+1;retryCounts[i]=count
        let delay=min(8.0,0.5*pow(2.0,Double(min(count-1,4))))
        q.asyncAfter(deadline:.now()+delay){[weak self] in
            guard let x=self,x.listeners[i]==nil else{return};x.startListener(i)
        }
    }
    func recoverListener(_ i:Int,_ l:NWListener,_ reason:String){
        guard listeners[i]===l else{return}
        log("\(label(i)) listener failed: \(reason); rebuilding only this listener")
        listeners.removeValue(forKey:i);l.stateUpdateHandler=nil;l.newConnectionHandler=nil;l.cancel()
        retryListener(i)
    }
    func startListener(_ i:Int){
        guard listeners[i]==nil else{return}
        let mac=i>=2,datagram=i%2==1
        let pt:UInt16?=i>=4 ? (datagram ? p.directMacUDP:p.directMacTCP) : mac ? (datagram ? p.relayMacUDP:p.relayMacTCP):(datagram ? p.relayGuestUDP:p.relayGuestTCP)
        do{
            let l=try listener(pt,datagram,mac && !p.test,p.test ? "127.0.0.1":nil)
            if mac && i<4 && !p.test{l.service=NWListener.Service(name:service,type:datagram ? "_kbbridge1._udp":"_kbbridge1._tcp",domain:"local.")}
            listeners[i]=l
            l.stateUpdateHandler={[weak self,weak l] s in
                guard let x=self,let l=l,x.listeners[i]===l else{return}
                switch s{
                case .ready:x.retryCounts[i]=0;log("\(x.label(i)) ready port \(l.port?.rawValue ?? 0)")
                case .failed(let e):x.recoverListener(i,l,String(describing:e))
                case .cancelled:x.recoverListener(i,l,"cancelled")
                default:break}
            }
            l.newConnectionHandler={[weak self,weak l] c in
                guard let x=self,let l=l,x.listeners[i]===l else{c.cancel();return}
                if datagram{let lane=x.datagrams;pointerQ.async{lane.accept(c,mac)}}else{x.acceptTCP(c,mac)}
            }
            l.start(queue:q)
        }catch{log("\(label(i)) listener creation failed: \(error); retrying");retryListener(i)}
    }
    func acceptTCP(_ c:NWConnection,_ mac:Bool){
        if peers[mac] != nil{log("Relay TCP duplicate \(mac)");c.cancel();return}
        log("Relay accepted TCP side mac=\(mac)")
        let w=Framed(c,awdl:mac && !p.test,role:mac ? "physical-Mac":"virtual-Mac");peers[mac]=w
        w.onFrame={[weak self,weak w] d in guard let x=self,x.peers[mac]===w else{return}
            if let other=x.peers[!mac]{other.send(d)}
            else if x.pending[mac]==nil,d.count<=65{x.pending[mac]=d;log("Relay awaiting other peer")}
            else{w?.close()}
        }
        w.onClose={[weak self,weak w] in guard let x=self,x.peers[mac]===w else{return}
            x.peers.removeValue(forKey:mac);x.pending.removeAll();let lane=x.datagrams;pointerQ.async{lane.resetGuest()}
            if let other=x.peers.removeValue(forKey:!mac){other.close()}
        }
        w.start()
        if let d=pending.removeValue(forKey:!mac){w.send(d)}
    }
}

final class Endpoint {
    let guest:Bool,p:Ports,ip:String,secret:SymmetricKey
    var tcpFinder=Finder(),udpFinder=Finder(),link:Secure?,tunnelUDP:Datagram?,localUDP:Datagram?
    var tcpListener:NWListener?,udpListener:NWListener?,streams:[UInt64:Raw]=[:],next:UInt64=1
    var service:String?,timer:DispatchSourceTimer?
    var nextTCP=0.0,nextUDP=0.0
    // Cache only a previously authenticated numeric endpoint on the AWDL interface.
    // A failed cached attempt falls back to Bonjour; never route this cache over Wi-Fi.
    var cachedHost:NWEndpoint.Host?,cachedInterface:NWInterface?,cachedService:String?
    var tryCachedTCP=true,tryCachedUDP=true,serviceFresh=false
    func remember(_ c:NWConnection){
        if p.test{cachedHost=NWEndpoint.Host("127.0.0.1");return}
        guard let path=c.currentPath,let i=path.availableInterfaces.first(where:{$0.name=="awdl0"}),
              let endpoint=path.remoteEndpoint,case let .hostPort(h,_)=endpoint else{return}
        switch h{case .ipv4(_),.ipv6(_):cachedHost=h;cachedInterface=i;default:break}
    }
    func cachedConnection(_ isUDP:Bool)->NWConnection?{
        guard let h=cachedHost,p.test || cachedInterface != nil else{return nil}
        let params=isUDP ? udp(!p.test):tcp(!p.test)
        if !p.test{params.requiredInterface=cachedInterface}
        return NWConnection(host:h,port:port(isUDP ? p.directMacUDP:p.directMacTCP),using:params)
    }
    var nativeMac:NativeMacMux?
    let nativePair:SymmetricKey?,receiverToken:SymmetricKey?
    init(_ guest:Bool,_ p:Ports,_ ip:String,_ key:SymmetricKey,_ pair:SymmetricKey?=nil,_ token:SymmetricKey?=nil){self.guest=guest;self.p=p;self.ip=ip;secret=key;nativePair=pair;receiverToken=token}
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
        if !guest,let k=nativePair,let token=receiverToken{do{let n=NativeMacMux(k,token,p);n.output={[weak self] d in self?.tunnelUDP?.send(d)};n.onStall={[weak self] in self?.tunnelUDP?.close()};try n.start();nativeMac=n}catch{log("Native side unavailable; original AWDL remains: \(error)")}}
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now(),repeating:.milliseconds(500))
        t.setEventHandler{[weak self] in self?.maintain()};t.resume()
    }
    func maintain(){
        let t=tick()
        if link==nil && t>=nextTCP {
            nextTCP=t+2
            if guest{connectTCP(connection(ip,p.relayGuestTCP),nil)}
            else if tryCachedTCP,let c=cachedConnection(false){
                tryCachedTCP=false
                log("Trying cached AWDL TCP path without Bonjour")
                connectTCP(c,cachedService,cached:true)
            }else if p.test{connectTCP(connection("127.0.0.1",p.relayMacTCP!),nil)}
            else{tcpFinder.begin(false,nil){[weak self] c,n in self?.connectTCP(c,n)}}
        }
        // A previously paired native mouse is allowed to reconnect independently.
        // Actual injection still requires the live, matching local session lease.
        let canStartUDP=link?.ready==true || (!guest && nativeMac != nil && cachedHost != nil)
        if canStartUDP, tunnelUDP==nil, t>=nextUDP{
            nextUDP=t+2
            if guest{connectUDP(connection(ip,p.relayGuestUDP,true))}
            else if tryCachedUDP,let c=cachedConnection(true){
                tryCachedUDP=false
                log("Trying cached AWDL UDP path without Bonjour")
                connectUDP(c,cached:true)
            }else if p.test{connectUDP(connection("127.0.0.1",p.relayMacUDP!,true))}
            else if cachedHost != nil || service != nil{udpFinder.begin(true,serviceFresh ? service:nil){[weak self] c,_ in self?.connectUDP(c)}}
        }
        tunnelUDP?.send(Data([0]))
    }
    func connectTCP(_ c:NWConnection,_ n:String?,cached:Bool=false){
        guard link==nil else{c.cancel();return}
        service=n;serviceFresh = !cached && n != nil;let s=Secure(Framed(c,awdl:!guest && !p.test,role:guest ? "guest-endpoint":"Mac-endpoint"),secret,guest);link=s
        s.onMessage={[weak self,weak s] k,n,d in guard let x=self,x.link===s else{return};x.message(k,n,d)}
        s.onReady={[weak self,weak s] in 
            guard let x=self,let s=s,x.link===s else{return}
            log(x.guest ? "Authenticated AWDL relay connected":"Authenticated Mac AWDL connected")
            if !x.guest{
                x.remember(c);if let n=n{x.cachedService=n};x.tryCachedTCP=true;x.tryCachedUDP=true
                if cached{log("Cached AWDL TCP authenticated")}
            }
            x.nextUDP=0;x.maintain()
        }
        s.onClose={[weak self,weak s] in guard let x=self,x.link===s else{return};x.link=nil;x.service=nil;x.serviceFresh=false
            // Normal encrypted streams are session-bound and always released.
            // The physical Mac native pointer uses an independent key and short-lived
            // local lease; keep its datagram socket and continue OFF/lease handling.
            if x.guest || x.nativeMac==nil{
                x.udpFinder.stop();x.nativeMac?.reset();x.tunnelUDP?.close();x.tunnelUDP=nil
            }else if x.tunnelUDP != nil{log("TCP disconnected; native UDP kept alive")}
            let old=x.streams;x.streams.removeAll();for a in old.values{a.close()};x.localUDP?.close();x.localUDP=nil
            log("Relay disconnected; old streams released");x.nextTCP=tick()+(cached ? 0.0:0.5)
        }
        s.start()
        if cached{
            q.asyncAfter(deadline:.now()+2.5){[weak self,weak s] in
                guard let x=self,let s=s,x.link===s,!s.ready else{return}
                log("Cached TCP attempt expired; returning to Bonjour discovery")
                s.wire.close()
            }
        }
    }
    func connectUDP(_ c:NWConnection,cached:Bool=false){
        guard tunnelUDP==nil,link?.ready==true || (!guest && nativeMac != nil && cachedHost != nil) else{c.cancel();return}
        let u=Datagram(c,awdl:!guest && !p.test);tunnelUDP=u
        u.onData={[weak self,weak u] d in guard let x=self,x.tunnelUDP===u else{return};if d.prefix(4)==nativeMagic{if !x.guest{x.nativeMac?.input(d)};return};guard let plain=x.link?.openUDP(d) else{return};if !x.guest && x.localUDP==nil{x.openMacUDP()};x.localUDP?.send(plain)}
        u.onClose={[weak self,weak u] in 
            if let x=self,x.tunnelUDP===u{
                x.nativeMac?.reset();x.tunnelUDP=nil;x.nextUDP=tick()+(cached ? 0.0:0.5)
                if !cached && x.cachedHost != nil{x.tryCachedUDP=true}
            }
        }
        u.start();if !guest{nativeMac?.begin()}
        if cached{
            q.asyncAfter(deadline:.now()+3){[weak self,weak u] in
                guard let x=self,let u=u,x.tunnelUDP===u,x.nativeMac?.cipher==nil else{return}
                log("Cached UDP attempt expired; returning to Bonjour discovery");u.close()
            }
        }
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
            if a==["--version"]{
                #if os(macOS)
                print("KeyBridge Mac resilient pointer relay 1.4")
                #else
                print("KeyBridge iPad fast pointer relay 1.4")
                #endif
                return
            }
            if a.first=="--relay" || a.first=="--relay-test" {
                let test=a.first=="--relay-test";let kp=a.count>1 ? a[1] : "/usr/local/share/keybridge-native/key.bin"
                let r=Relay(test ? .testRelay : Ports(),nativeKey(kp));try r.start();withExtendedLifetime(r){dispatchMain()}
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
            let kp=test && a.count>2 && !guest ? a[2] : NSHomeDirectory()+"/Library/Application Support/KeyBridge-Native/native-key.bin"
            let pair=guest ? nil:nativeKey(kp)
            let e=Endpoint(guest,p,ip,k,pair,SymmetricKey(data:Data(secret.utf8)));try e.start();withExtendedLifetime(e){dispatchMain()}
            #else
            throw Fault.invalid
            #endif
        }catch{log("AWDL service startup failed: \(error)");exit(1)}
    }
}

