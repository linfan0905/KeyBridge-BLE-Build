import Foundation
import CoreBluetooth
import CryptoKit
import Network
import Dispatch
import Darwin
#if os(iOS)
import UIKit
#else
import AppKit
#endif

#if os(iOS)
final class IPadBLEBridge{
    let key:SymmetricKey
    let central:BLECentral
    let capture:NativeHostMux
    var guestListener:NWListener?,udpListener:NWListener?,guest:Framed?,guestUDP:Datagram?
    var hostReady=false,latestFallback:Data?,lastFallback=0.0
    var timer:DispatchSourceTimer?
    init(_ k:SymmetricKey){key=k;central=BLECentral(k);capture=NativeHostMux(k,false)}
    func start()throws{
        try pointerQ.sync{
            capture.compactOutput=true
            capture.canOutput={[weak self] in self?.central.fastReady ?? false}
            capture.output={[weak self] d in self?.central.fastSend(d) ?? false}
            capture.controlOutput={[weak self] d in self?.central.send(3,d) ?? false}
            try capture.start()
            central.onUp={[weak self] in q.async{self?.hostReady=true}}
            central.onDown={[weak self] in
                self?.capture.reset()
                q.async{guard let x=self else{return};x.hostReady=false;x.guest?.close();x.guestUDP?.close()}
            }
            central.onData={[weak self] k,d in
                guard let x=self else{return}
                if k==3{x.capture.input(d)}
                else if k==1{q.async{x.guest?.send(d)}}
                else if k==2{q.async{_ = x.guestUDP?.send(d)}}
                else if k==5{q.async{x.guest?.close()}}
            }
            central.start()
            let t=DispatchSource.makeTimerSource(queue:pointerQ);timer=t
            t.schedule(deadline:.now(),repeating:.milliseconds(40));t.setEventHandler{[weak self] in
                guard let x=self else{return};x.capture.maintain()
                if let d=x.latestFallback,x.central.ready{
                    // Native mouse movement uses a separate ATT write command.
                    // Forward only a fresh guest fallback sample per 40ms.
                    if x.central.fastSend(d){x.latestFallback=nil}
                    else if x.central.pending.isEmpty && !x.central.writing{
                        if x.central.send(2,d){x.latestFallback=nil}
                    }
                }else{x.latestFallback=nil}
            };t.resume()
        }
        let t=try listener(18865,false);guestListener=t
        t.stateUpdateHandler={s in if case .ready=s{log("BLE VM control listener ready")}else if case .failed(let e)=s{log("BLE VM listener failed \(e)")}}
        t.newConnectionHandler={[weak self] c in self?.accept(c)}
        t.start(queue:q)
        let u=try listener(18868,true);udpListener=u
        u.newConnectionHandler={[weak self] c in self?.acceptUDP(c)}
        u.start(queue:q)
    }
    func send(_ type:UInt8,_ d:Data=Data()){
        let central=self.central
        pointerQ.async{if !central.send(type,d),central.ready{central.fail("BLE control queue failed")}}
    }
    func accept(_ c:NWConnection){
        guard hostReady,guest==nil else{c.cancel();return}
        let w=Framed(c);guest=w
        w.onReady={[weak self] in self?.send(4)}
        w.onFrame={[weak self,weak w] d in guard let x=self,x.guest===w else{return};x.send(1,d)}
        w.onClose={[weak self,weak w] in guard let x=self,x.guest===w else{return};x.guest=nil;x.guestUDP?.close();x.send(5)}
        w.start()
    }
    func acceptUDP(_ c:NWConnection){
        guard hostReady else{c.cancel();return}
        guestUDP?.close();let u=Datagram(c);guestUDP=u
        u.onData={[weak self,weak u] d in
            guard let x=self,x.guestUDP===u,d != Data([0]) else{return}
            pointerQ.async{x.latestFallback=d}
        }
        u.onClose={[weak self,weak u] in if let x=self,x.guestUDP===u{x.guestUDP=nil}}
        u.start()
    }
}
final class PermissionUI:UIResponder,UIApplicationDelegate,CBCentralManagerDelegate{
    var window:UIWindow?,manager:CBCentralManager?,label:UILabel?
    func application(_ application:UIApplication,didFinishLaunchingWithOptions opts:[UIApplication.LaunchOptionsKey:Any]?) -> Bool{
        let w=UIWindow(frame:UIScreen.main.bounds);window=w
        let vc=UIViewController();vc.view.backgroundColor = .systemBackground
        let l=UILabel();l.textAlignment = .center;l.numberOfLines=0;l.translatesAutoresizingMaskIntoConstraints=false
        l.text="KeyBridge 蓝牙权限\n请允许蓝牙。现有配对密钥会自动验证，无需输入配对码。"
        vc.view.addSubview(l);NSLayoutConstraint.activate([l.centerYAnchor.constraint(equalTo:vc.view.centerYAnchor),l.leadingAnchor.constraint(equalTo:vc.view.leadingAnchor,constant:24),l.trailingAnchor.constraint(equalTo:vc.view.trailingAnchor,constant:-24)])
        label=l;w.rootViewController=vc;w.makeKeyAndVisible()
        manager=CBCentralManager(delegate:self,queue:.main)
        return true
    }
    func centralManagerDidUpdateState(_ c:CBCentralManager){
        switch c.state{
        case .poweredOn:label?.text="蓝牙已获准。\n现在可以返回 Virtual Mac。\n后台服务会使用已有配对，无需验证码。"
        case .unauthorized:label?.text="请在 iPad 设置中允许 KeyBridge Direct BLE 使用蓝牙。"
        case .poweredOff:label?.text="蓝牙已关闭，请开启 iPad 蓝牙。"
        default:break
        }
    }
}
final class DaemonBootstrap{
    let key:SymmetricKey
    var bridge:IPadBLEBridge?,timer:DispatchSourceTimer?
    init(_ k:SymmetricKey){key=k}
    func start(){
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now(),repeating:3)
        t.setEventHandler{[weak self] in
            guard let x=self,x.bridge==nil else{return}
            guard CBManager.authorization == .allowedAlways else{log("Bluetooth permission not yet granted; open KeyBridge Direct BLE once");return}
            do{let b=IPadBLEBridge(x.key);try b.start();x.bridge=b;x.timer?.cancel();x.timer=nil;log("BLE direct daemon started")}
            catch{log("BLE startup unavailable: \(error)");exit(78)}
        };t.resume()
    }
}
#else
final class BLEFrameChannel:FrameChannel {
    var onFrame:((Data)->Void)?,onReady:(()->Void)?,onClose:(()->Void)?
    var closed=false
    var transmit:((UInt8,Data)->Bool)?
    func start(){onReady?()}
    func send(_ d:Data){if !closed,transmit?(1,d) != true{close()}}
    func close(){finish(true)}
    func finish(_ tell:Bool){guard !closed else{return};closed=true;if tell{_ = transmit?(5,Data())};let cb=onClose;onFrame=nil;onReady=nil;onClose=nil;cb?()}
}
final class MacBLEBridge {
    let peripheral:BLEPeripheral
    let secret:SymmetricKey
    let native:NativeMacMux
    var link:Secure?,pipe:BLEFrameChannel?,streams:[UInt64:Raw]=[:],localUDP:Datagram?
    init(_ key:SymmetricKey,_ master:SymmetricKey,_ token:SymmetricKey){
        peripheral=BLEPeripheral(key);secret=master;native=NativeMacMux(key,token,Ports())
    }
    func start()throws{
        native.output={[weak self] d in _ = self?.peripheral.send(3,d)}
        native.onSessionActive={[weak self] in self?.peripheral.requestLowLatency("mouse control session",minInterval:5)}
        try native.start()
        peripheral.onUp={[weak self] in self?.native.begin()}
        peripheral.onDown={[weak self] in self?.native.reset();self?.drop(false)}
        peripheral.onData={[weak self] k,d in self?.receive(k,d)}
        peripheral.onFast={[weak self] d in
            guard let x=self else{return}
            if d.prefix(4)==nativeMagic || (d.first==0x55 && d.count==25){x.native.input(d)}
            else{x.receive(2,d)}
        }
        peripheral.start()
    }
    func drop(_ tell:Bool){
        let old=pipe;pipe=nil;link=nil
        old?.finish(tell)
        let prev=streams;streams.removeAll();for r in prev.values{r.close()}
        let u=localUDP;localUDP=nil;u?.close()
    }
    func open(){
        peripheral.requestLowLatency("new guest session",minInterval:8)
        drop(false)
        let w=BLEFrameChannel();pipe=w
        w.transmit={[weak self] k,d in self?.peripheral.send(k,d) ?? false}
        let s=Secure(w,secret,false);link=s
        s.onReady={log("BLE guest authenticated using existing KeyBridge token")}
        s.onMessage={[weak self,weak s] k,n,d in guard let x=self,x.link===s else{return};x.message(k,n,d)}
        s.onClose={[weak self,weak s] in guard let x=self,x.link===s else{return};x.drop(false)}
        s.start()
    }
    func receive(_ k:UInt8,_ d:Data){
        switch k{
        case 1:pipe?.onFrame?(d)
        case 2:
            guard let data=link?.openUDP(d) else{return}
            if localUDP==nil{
                let u=Datagram(connection("127.0.0.1",18768,true));localUDP=u
                u.onData={[weak self,weak u] d in guard let x=self,x.localUDP===u,let out=x.link?.sealUDP(d) else{return};_ = x.peripheral.send(2,out)}
                u.onClose={[weak self,weak u] in if let x=self,x.localUDP===u{x.localUDP=nil}}
                u.start()
            }
            _ = localUDP?.send(data)
        case 3:native.input(d)
        case 4:open()
        case 5:drop(false)
        default:break
        }
    }
    func message(_ k:UInt8,_ n:UInt64,_ d:Data){
        switch k{
        case 1:
            guard n>0,d.isEmpty,streams[n]==nil,streams.count<8 else{pipe?.close();return}
            let a=Raw(connection("127.0.0.1",18765));streams[n]=a
            a.onData={[weak self,weak a] d in if let x=self,x.streams[n]===a{x.link?.send(2,n,d)}}
            a.onClose={[weak self,weak a] in if let x=self,x.streams[n]===a{x.streams.removeValue(forKey:n);x.link?.send(3,n,Data())}}
            a.start()
        case 2:if !d.isEmpty{streams[n]?.send(d)}
        case 3:streams.removeValue(forKey:n)?.finish()
        default:break
        }
    }
}
#endif

@main struct Main{
    static func main(){
        let args=Array(CommandLine.arguments.dropFirst())
        if args==["--version"]{print("KeyBridge Direct BLE Mac 1.2 low latency");return}
        #if os(iOS)
        if args.first=="--relay"{
            guard let k=nativeKey("/usr/local/share/keybridge-native/key.bin") else{log("Existing native pair key unavailable; refusing unpaired connection");exit(78)}
            let d=DaemonBootstrap(k);d.start();withExtendedLifetime(d){dispatchMain()}
        }else{
            _=UIApplicationMain(CommandLine.argc,CommandLine.unsafeArgv,nil,NSStringFromClass(PermissionUI.self))
        }
        #else
        if args==["--codec-test"]{codecTest();return}
        guard args.count==2,args[0]=="--mac",
              let raw=try? String(contentsOfFile:args[1],encoding:.utf8) else{log("Existing physical pair token required");exit(78)}
        let token=raw.trimmingCharacters(in:.whitespacesAndNewlines)
        guard token.count==48,token.allSatisfy({"0123456789abcdefABCDEF".contains($0)}),
              let k=nativeKey(NSHomeDirectory()+"/Library/Application Support/KeyBridge-Native/native-key.bin") else{log("Existing verified pair required; refusing unpaired control");exit(78)}
        let m=SymmetricKey(data:Data(SHA256.hash(data:Data(("KeyBridgeAWDL1:"+token.lowercased()).utf8))))
        let app=NSApplication.shared;app.setActivationPolicy(.accessory)
        let b=MacBLEBridge(k,m,SymmetricKey(data:Data(token.utf8)))
        do{try b.start()}catch{log("BLE startup failed \(error)");exit(78)}
        withExtendedLifetime(b){app.run()}
        #endif
    }
}

#if os(macOS)
final class TestFrame:FrameChannel{
    var onFrame:((Data)->Void)?,onReady:(()->Void)?,onClose:(()->Void)?
    var closed=false,frames=[Data]()
    func start(){onReady?()}
    func send(_ d:Data){if !closed{frames.append(d)}}
    func close(){closed=true;onClose?()}
}
func codecTest(){
    var policy=BLELatencyPolicy()
    precondition(policy.request(100,0))
    precondition(!policy.request(101,1.5))
    precondition(policy.request(102,1.5))
    precondition(!policy.heartbeat(120))
    precondition(!policy.heartbeat(122))
    precondition(policy.heartbeat(124.1))
    precondition(!policy.heartbeat(126.2))
    precondition(!policy.heartbeat(128.3))
    print("Latency policy: low preference on connect; repeated jitter only, rate-limited, no forced disconnect passed")
    let key=SymmetricKey(size:.bits256)
    let a=BLEAuth(key,true),b=BLEAuth(key,false)
    var ab=[Data](),ba=[Data](),received=[Data]()
    a.emit={ab.append($0);return true};b.emit={ba.append($0);return true}
    b.onData={_,d in received.append(d)}
    a.start()
    do{
        try b.receive(ab.removeFirst());try a.receive(ba.removeFirst());try b.receive(ab.removeFirst());try a.receive(ba.removeFirst())
        precondition(a.ready && b.ready)
        for n in 0..<120{precondition(a.send(1,Data([UInt8(n)])))}
        var parser=BLEFramer()
        let all=ab.reduce(into:Data()){$0.append(bleFrame($1))}
        for i in stride(from:0,to:all.count,by:20){
            for f in try parser.feed(Data(all[i..<min(i+20,all.count)])){try b.receive(f)}
        }
        precondition(received.count==120 && received.last==Data([119]))
        do{try b.receive(ab[0]);fatalError("Replay accepted")}catch{}
        let bad=BLEAuth(SymmetricKey(size:.bits256),false);let fresh=BLEAuth(key,true)
        var hello=Data();fresh.emit={hello=$0;return true};fresh.start()
        do{try bad.receive(hello);fatalError("Wrong key accepted")}catch{}
        print("Paired-key automatic auth, fragmented reliable records 120/120, replay and wrong-key rejection passed")
        let p=NativeHostMux(key,true)
        let nonce=random(16),challenge=random(16)
        let enc=MuxCrypto(key,nonce,challenge,false),dec=MuxCrypto(key,nonce,challenge,true)
        for i in 0..<120 {
            let data=Data("vm-test|\(i)|\(i)".utf8)
            let b=enc.seal(data)!
            precondition(dec.open(b)==data)
            precondition(dec.open(b)==nil)
            let point=enc.sealPoint("vm-test",i*1000,i*2000)!
            precondition(point.count==25 && dec.openPoint(point,"wrong-session")==nil)
            let xy=dec.openPoint(point,"vm-test")!
            precondition(abs(xy.0-i*1000)<=8 && abs(xy.1-i*2000)<=8 && dec.openPoint(point,"vm-test")==nil)
        }
        _=p
        print("Independent compact native pointer 25 bytes, 120/120, wrong session and duplicate rejection passed")
        let ga=TestFrame(),ma=TestFrame()
        let guest=Secure(ga,key,true),mac=Secure(ma,key,false)
        guest.start();mac.start()
        func pump(){
            for _ in 0..<20{
                if ga.frames.isEmpty && ma.frames.isEmpty{return}
                while !ga.frames.isEmpty{ma.onFrame?(ga.frames.removeFirst())}
                while !ma.frames.isEmpty{ga.onFrame?(ma.frames.removeFirst())}
            }
        }
        pump();precondition(guest.ready && mac.ready)
        var got=Data()
        mac.onMessage={kind,n,d in if kind==2 && n==1{got=d}}
        let trial=random(4096);guest.send(2,1,trial);pump();precondition(got==trial)
        let ud=random(75);precondition(mac.openUDP(guest.sealUDP(ud)!)==ud)
        ga.close();ma.close();precondition(!guest.ready && !mac.ready)
        print("Original guest Secure handshake, control stream, UDP and close over abstract BLE channel passed")
    }catch{fatalError("Codec: \(error)")}
}
#endif
