import Foundation
import Network
import CryptoKit
import Security
import Dispatch
import Darwin

let q=DispatchQueue.main
let magic=Data("KBN1".utf8),captureMagic=Data("KBP1".utf8)
func log(_ s:String){print(s);fflush(stdout)}
func now()->Double{ProcessInfo.processInfo.systemUptime}
func rnd(_ n:Int)->Data{var d=Data(count:n);precondition(d.withUnsafeMutableBytes{SecRandomCopyBytes(kSecRandomDefault,n,$0.baseAddress!)}==errSecSuccess);return d}
func be(_ n:UInt64)->Data{var a=n.bigEndian;return withUnsafeBytes(of:&a){Data($0)}}
func number(_ d:Data)->UInt64{d.reduce(0){($0<<8)|UInt64($1)}}
func hex(_ d:Data)->String{d.map{String(format:"%02x",$0)}.joined()}
func mac(_ k:SymmetricKey,_ d:Data)->Data{Data(HMAC<SHA256>.authenticationCode(for:d,using:k))}
func params(_ awdl:Bool=false)->NWParameters{let p=NWParameters.udp;p.includePeerToPeer=awdl;return p}
func port(_ p:UInt16)->NWEndpoint.Port{NWEndpoint.Port(rawValue:p)!}
func localListener(_ p:UInt16)throws->NWListener{let n=params();n.requiredLocalEndpoint = .hostPort(host:"127.0.0.1",port:port(p));return try NWListener(using:n)}
func localConnection(_ p:UInt16)->NWConnection{NWConnection(host:"127.0.0.1",port:port(p),using:params())}
func validSID(_ s:String)->Bool{!s.isEmpty && s.count<=100 && s.utf8.allSatisfy{($0>=48 && $0<=57)||($0>=65 && $0<=90)||($0>=97 && $0<=122)||$0==45}}
func ctl(_ d:Data)->(String,Double)?{
    guard d.count<=150,let s=String(data:d,encoding:.utf8) else{return nil}
    let f=s.split(separator:"|",omittingEmptySubsequences:false)
    guard f.count==2,validSID(String(f[0])),let area=Double(f[1]),area.isFinite,area>=0.3,area<=1 else{return nil}
    return(String(f[0]),area)
}
func path(_ c:NWConnection)->String{c.currentPath?.availableInterfaces.map{$0.name}.joined(separator:",") ?? "-"}
final class UDP {
    let c:NWConnection,awdl:Bool
    var onData:((Data)->Void)?,onReady:(()->Void)?,onClose:(()->Void)?
    var ready=false,closed=false,queued=0,last=now()
    init(_ c:NWConnection,_ awdl:Bool=false){self.c=c;self.awdl=awdl}
    func start(){
        c.stateUpdateHandler={[weak self] s in guard let x=self,!x.closed else{return};switch s{
        case .ready:
            if x.awdl && !path(x.c).split(separator:",").contains("awdl0"){x.close();return}
            x.ready=true;x.onReady?();x.read()
        case .failed(_),.cancelled:x.close()
        default:break}}
        c.start(queue:q);q.asyncAfter(deadline:.now()+5){[weak self] in if let x=self,!x.ready{x.close()}}
    }
    func read(){
        guard !closed else{return}
        c.receiveMessage{[weak self] d,_,_,e in guard let x=self,!x.closed else{return};if e != nil{x.close();return};if let d=d,!d.isEmpty,d.count<=512{x.last=now();x.onData?(d)};x.read()}
    }
    func send(_ d:Data){
        guard ready,!closed,d.count<=512,queued<2 else{return}
        queued+=1;c.send(content:d,completion:.contentProcessed{[weak self] e in guard let x=self else{return};x.queued-=1;if e != nil{x.close()}})
    }
    func close(){guard !closed else{return};closed=true;c.cancel();let cb=onClose;onClose=nil;onData=nil;onReady=nil;cb?()}
}
final class Crypto {
    let key:SymmetricKey,nonce:Data,challenge:Data
    var tx:UInt64=0,rx:UInt64=0
    let toHost:Bool
    init(_ key:SymmetricKey,_ nonce:Data,_ challenge:Data,_ toHost:Bool){self.key=key;self.nonce=nonce;self.challenge=challenge;self.toHost=toHost}
    func seal(_ plain:Data)->Data?{
        tx+=1;let h=magic+Data([toHost ? 3:4])+be(tx)
        guard let b=try? AES.GCM.seal(plain,using:key,authenticating:nonce+challenge+h),let d=b.combined else{return nil}
        return h+d
    }
    func open(_ d:Data)->Data?{
        guard d.count>=41,d.prefix(4)==magic,d[4]==(toHost ? 4:3) else{return nil}
        let h=Data(d.prefix(13)),n=number(Data(h.suffix(8)))
        guard n>rx,let b=try? AES.GCM.SealedBox(combined:Data(d.dropFirst(13))),
              let plain=try? AES.GCM.open(b,using:key,authenticating:nonce+challenge+h) else{return nil}
        rx=n;return plain
    }
}
struct Config {
    var raw:UInt16=18878,control:UInt16=18879,output:UInt16=18768,servicePort:UInt16?=nil
    var test=false
    static var loopback:Config{Config(raw:19878,control:19879,output:19768,servicePort:19877,test:true)}
}
final class Host {
    let key:SymmetricKey,config:Config
    let name="KBNative-"+UUID().uuidString.lowercased()
    var capture:NWListener?,service:NWListener?,peer:UDP?,rawPeer:UDP?
    var cipher:Crypto?,nonce=Data(),challenge=Data(),sid="",area=0.6
    var lastControl=0.0,peerTime=0.0,active=false,timer:DispatchSourceTimer?
    init(_ k:SymmetricKey,_ c:Config){key=k;config=c}
    let activePath="/var/mobile/Library/Application Support/KeyBridgeNative/active"
    func setActive(_ v:Bool){
        guard v != active else{return};active=v
        if !config.test{if v{_ = FileManager.default.createFile(atPath:activePath,contents:Data(),attributes:[.posixPermissions:0o600])}else{try? FileManager.default.removeItem(atPath:activePath)}}
    }
    func start() throws{
        if !config.test{try? FileManager.default.removeItem(atPath:activePath)}
        let c=try localListener(config.raw);capture=c
        c.newConnectionHandler={[weak self] n in self?.acceptRaw(n)}
        c.stateUpdateHandler={s in switch s{case .ready:log("Native host capture listener ready");case .failed(let e):log("Native capture listener failed: \(e)");exit(1);default:break}}
        c.start(queue:q)
        let l:NWListener
        if let p=config.servicePort{l=try localListener(p)}else{l=try NWListener(using:params(true));l.service=NWListener.Service(name:name,type:"_kbnative1._udp",domain:"local.")}
        service=l;l.newConnectionHandler={[weak self] n in self?.acceptMac(n)}
        l.stateUpdateHandler={s in switch s{case .ready:log("Native host AWDL service ready");case .failed(let e):log("Native AWDL service failed: \(e)");exit(1);default:break}}
        l.start(queue:q)
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now()+0.5,repeating:0.5)
        t.setEventHandler{[weak self] in guard let x=self else{return};if x.active && now()-x.lastControl>1.5{x.setActive(false);x.sid=""};if x.peer != nil && now()-x.peerTime>5{x.peer?.close()}}
        t.resume()
    }
    func acceptMac(_ n:NWConnection){
        if peer != nil && now()-peerTime<3 {n.cancel();return}
        peer?.close();let u=UDP(n,!config.test);peer=u;peerTime=now();cipher=nil;setActive(false);sid=""
        u.onData={[weak self,weak u] d in if let x=self,x.peer===u{x.control(d)}}
        u.onClose={[weak self,weak u] in if let x=self,x.peer===u{x.peer=nil;x.cipher=nil;x.setActive(false);x.sid=""}}
        u.start()
    }
    func control(_ d:Data){
        if d.count==21,d.prefix(5)==magic+Data([1]){
            let n=Data(d.suffix(16))
            // New challenge for each peer nonce, so an old control packet never re-enables input.
            if cipher==nil || nonce != n {nonce=n;challenge=rnd(16);cipher=Crypto(key,nonce,challenge,false);setActive(false);sid=""}
            let h=magic+Data([2])+nonce+challenge;peer?.send(h+mac(key,h));return
        }
        guard let c=cipher,let data=c.open(d) else{return}
        peerTime=now()
        if data==Data("OFF".utf8){setActive(false);sid=""}
        else if let v=ctl(data){sid=v.0;area=v.1;lastControl=now();setActive(true)}
        else{setActive(false);sid=""}
        if let a=c.seal(Data("ACK".utf8)){peer?.send(a)}
    }
    func acceptRaw(_ n:NWConnection){
        // Local-only feed from the Virtual Mac app. No keyboard or global HID events.
        rawPeer?.close();let u=UDP(n);rawPeer=u
        u.onData={[weak self,weak u] d in if let x=self,x.rawPeer===u{x.raw(d)}}
        u.onClose={[weak self,weak u] in if let x=self,x.rawPeer===u{x.rawPeer=nil}}
        u.start()
    }
    func raw(_ d:Data){
        guard active,now()-lastControl<1.5,let c=cipher,d.count==12,d.prefix(4)==captureMagic else{return}
        let x=number(Data(d.dropFirst(4).prefix(4))),y=number(Data(d.suffix(4)))
        guard x<=1000000,y<=1000000 else{return}
        func mapped(_ v:UInt64)->Int{Int((max(0,min(1,(Double(v)/1000000-(1-area)/2)/area))*1000000).rounded())}
        let plain=Data("\(sid)|\(mapped(x))|\(mapped(y))".utf8)
        if let packet=c.seal(plain){peer?.send(packet)}
    }
}
#if os(macOS)
final class Mac {
    let key:SymmetricKey,token:SymmetricKey,config:Config
    var ctlListener:NWListener?,controlPeer:UDP?,out:UDP?,remote:UDP?,browser:NWBrowser?
    var cipher:Crypto?,helloNonce=Data(),lastReply=0.0,lastLocal=0.0,lastTry=0.0
    var sid="",area=0.6,seq=UInt64(Date().timeIntervalSince1970*1000000)
    var timer:DispatchSourceTimer?
    init(_ k:SymmetricKey,_ token:SymmetricKey,_ c:Config){key=k;self.token=token;config=c}
    func start()throws{
        let l=try localListener(config.control);ctlListener=l
        l.newConnectionHandler={[weak self] n in self?.acceptLocal(n)}
        l.stateUpdateHandler={s in switch s{case .ready:log("Native pointer control ready");case .failed(let e):log("Native control listener failed: \(e)");exit(1);default:break}}
        l.start(queue:q);ensureOutput()
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now(),repeating:.milliseconds(300));t.setEventHandler{[weak self] in self?.maintain()};t.resume()
    }
    func acceptLocal(_ n:NWConnection){
        controlPeer?.close();let u=UDP(n);controlPeer=u
        u.onData={[weak self,weak u] d in guard let x=self,x.controlPeer===u else{return};if let v=ctl(d){x.sid=v.0;x.area=v.1;x.lastLocal=now()}else{x.sid="";x.lastLocal=0}}
        u.onClose={[weak self,weak u] in if let x=self,x.controlPeer===u{x.controlPeer=nil;x.sid="";x.lastLocal=0}}
        u.start()
    }
    func ensureOutput(){if out==nil || out?.closed==true{out=UDP(localConnection(config.output));out?.start()}}
    func maintain(){
        ensureOutput()
        if remote==nil && browser==nil && now()-lastTry>1{
            lastTry=now()
            if let p=config.servicePort{connect(localConnection(p))}
            else{discover()}
        }
        if let u=remote{
            if now()-lastReply>5{u.close();return}
            if let c=cipher{
                let txt=now()-lastLocal<1.0 && !sid.isEmpty ? "\(sid)|\(area)":"OFF"
                if let d=c.seal(Data(txt.utf8)){u.send(d)}
            }else{u.send(magic+Data([1])+helloNonce)}
        }
    }
    func discover(){
        let n=NWBrowser(for:.bonjour(type:"_kbnative1._udp",domain:"local."),using:params(true));browser=n
        n.stateUpdateHandler={[weak self,weak n] s in if let x=self,x.browser===n,case .failed=s{n?.cancel();x.browser=nil}}
        n.browseResultsChangedHandler={[weak self,weak n] rs,_ in
            guard let x=self,x.browser===n else{return}
            let candidates=rs.compactMap{r -> (NWEndpoint,NWInterface)? in
                guard case let .service(name,type,domain,_)=r.endpoint,name.hasPrefix("KBNative-"),let i=r.interfaces.first(where:{$0.name=="awdl0"}) else{return nil}
                return(.service(name:name,type:type,domain:domain,interface:i),i)
            }
            guard candidates.count==1,let (e,i)=candidates.first else{return}
            n?.cancel();x.browser=nil;let p=params(true);p.requiredInterface=i;x.connect(NWConnection(to:e,using:p))
        }
        n.start(queue:q);q.asyncAfter(deadline:.now()+15){[weak self,weak n] in if let x=self,x.browser===n{n?.cancel();x.browser=nil}}
    }
    func connect(_ n:NWConnection){
        let u=UDP(n,!config.test);remote=u;cipher=nil;helloNonce=rnd(16);lastReply=now()
        u.onData={[weak self,weak u] d in if let x=self,x.remote===u{x.input(d)}}
        u.onClose={[weak self,weak u] in if let x=self,x.remote===u{x.remote=nil;x.cipher=nil;log("Native pointer direct path closed; existing KeyBridge unaffected")}}
        u.start()
    }
    func input(_ d:Data){
        if cipher==nil,d.count==69,d.prefix(5)==magic+Data([2]),Data(d.dropFirst(5).prefix(16))==helloNonce{
            let h=Data(d.prefix(37)),challenge=Data(h.suffix(16))
            guard HMAC<SHA256>.isValidAuthenticationCode(Data(d.suffix(32)),authenticating:h,using:key) else{return}
            cipher=Crypto(key,helloNonce,challenge,true);lastReply=now();log("Native pointer path authenticated");return
        }
        guard let c=cipher,let p=c.open(d) else{return}
        lastReply=now()
        if p==Data("ACK".utf8){return}
        guard now()-lastLocal<1.0,!sid.isEmpty,let s=String(data:p,encoding:.utf8) else{return}
        let f=s.split(separator:"|",omittingEmptySubsequences:false)
        guard f.count==3,f[0]==sid,let x=Int(f[1]),let y=Int(f[2]),x>=0,x<=1000000,y>=0,y<=1000000 else{return}
        seq+=1;let body="KBH1|\(sid)|\(seq)|\(x)|\(y)"
        let sign=hex(mac(token,Data(body.utf8)))
        out?.send(Data((body+"|"+sign).utf8))
    }
}
#endif
@main struct Main {
    static func main(){
        let a=Array(CommandLine.arguments.dropFirst())
        do{
            if a==["--version"]{log("KeyBridge Native Pointer 1.0");return}
            guard a.count>=2 else{throw NSError(domain:"Native pointer args",code:1)}
            let keyData=try Data(contentsOf:URL(fileURLWithPath:a[1]));guard keyData.count==32 else{throw NSError(domain:"Native pointer key",code:2)}
            let key=SymmetricKey(data:keyData);let c=a[0].hasSuffix("-test") ? Config.loopback:Config()
            if a[0]=="--host" || a[0]=="--host-test"{let h=Host(key,c);try h.start();withExtendedLifetime(h){dispatchMain()}}
            #if os(macOS)
            if a.count==3 && (a[0]=="--mac" || a[0]=="--mac-test"){
                let raw=try String(contentsOfFile:a[2],encoding:.utf8).trimmingCharacters(in:.whitespacesAndNewlines)
                guard raw.count==48,raw.allSatisfy({"0123456789abcdefABCDEF".contains($0)}) else{throw NSError(domain:"Existing KeyBridge key",code:3)}
                let m=Mac(key,SymmetricKey(data:Data(raw.utf8)),c);try m.start();withExtendedLifetime(m){dispatchMain()}
            }
            #endif
            throw NSError(domain:"Native pointer mode",code:4)
        }catch{log("Native pointer startup failed: \(error)");exit(1)}
    }
}
