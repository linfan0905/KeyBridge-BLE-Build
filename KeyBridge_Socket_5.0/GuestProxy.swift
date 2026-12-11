import Foundation
import Network
import CryptoKit
import Darwin

final class Proxy {
    let host:String,key:SymmetricKey
    var listener:NWListener?,local:NWConnection?,remote:Wire?
    var buffer=Data(),challenge=Data(),tx:UInt64=0,rx:UInt64=0,ready=false,queued=0
    var last=Date(),timer:Timer?
    init(host:String,key:Data){self.host=host;self.key=SymmetricKey(data:key)}
    func start() throws {
        let p=tcpParams()
        p.requiredLocalEndpoint = .hostPort(host:"127.0.0.1",port:18767)
        // The local endpoint already contains the port. Passing it again causes EINVAL.
        let l=try NWListener(using:p);listener=l
        l.stateUpdateHandler={state in
            switch state {
            case .ready:print("VM 本地代理就绪 127.0.0.1:18767；切换 Hammerspoon KB 到 Socket BLE");fflush(stdout)
            case .failed(let e):print("本地代理失败：\(e)");exit(1)
            default:break
            }
        }
        l.newConnectionHandler={[weak self] c in self?.accept(c)}
        l.start(queue:.main)
        timer=Timer.scheduledTimer(withTimeInterval:0.5,repeats:true){[weak self] _ in
            guard let s=self,s.local != nil else{return}
            if !s.ready,Date().timeIntervalSince(s.last)>10{s.close()}
        }
    }
    func close(){
        let l=local,w=remote;local=nil;remote=nil;ready=false;buffer.removeAll();queued=0
        l?.cancel();w?.close();print("控制连接关闭；可重新切换")
    }
    func accept(_ c:NWConnection){
        guard local==nil else{c.cancel();return}
        // The listener is explicitly bound to loopback, never the LAN.
        local=c;buffer.removeAll();challenge.removeAll();tx=0;rx=0;ready=false;last=Date()
        let w=Wire(NWConnection(host:NWEndpoint.Host(host),port:18766,using:tcpParams()));remote=w
        c.stateUpdateHandler={[weak self,weak c] state in
            guard let s=self,s.local===c else{return}
            switch state{case .failed(_),.cancelled:s.close();default:break}
        }
        c.start(queue:.main)
        w.onClose={[weak self,weak w] in if let s=self,s.remote===w{s.close()}}
        w.onFrame={[weak self,weak w] d in
            guard let s=self,let w=w,s.remote===w else{return}
            do{
                if s.challenge.isEmpty{
                    guard d.count==16 else{s.close();return}
                    s.challenge=d;s.send(Data("KB-SOCKET5".utf8));return
                }
                let plain=try decrypt(d,s.key,s.challenge,2,s.rx);s.rx+=1
                if !s.ready{
                    guard plain==Data("READY".utf8) else{s.close();return}
                    s.ready=true;print("VM → iPad → Mac 通道已建立")
                    s.toLocal(plain);s.readLocal(c);return
                }
                s.toLocal(plain)
            }catch{print("加密认证失败");s.close()}
        }
        w.start()
    }
    func toLocal(_ d:Data){
        guard let c=local,d.count<=4096,!d.contains(10),queued<64 else{close();return}
        var data=d;data.append(10);queued+=1
        c.send(content:data,completion:.contentProcessed{[weak self,weak c] e in
            guard let s=self,s.local===c else{return}
            s.queued-=1;if e != nil{s.close()}
        })
    }
    func send(_ d:Data){
        guard let w=remote,!challenge.isEmpty else{close();return}
        do{w.send(try encrypt(d,key,challenge,1,tx));tx+=1}catch{close()}
    }
    func readLocal(_ c:NWConnection){
        guard local===c,ready else{return}
        c.receive(minimumIncompleteLength:1,maximumLength:8192){[weak self,weak c] d,_,done,e in
            guard let s=self,let c=c,s.local===c else{return}
            if let d=d{s.buffer.append(d)}
            while let i=s.buffer.firstIndex(of:10){
                let line=Data(s.buffer.prefix(upTo:i));s.buffer=Data(s.buffer.suffix(from:s.buffer.index(after:i)))
                guard !line.isEmpty,line.count<=4096 else{s.close();return}
                s.send(line);if s.local==nil{return}
            }
            guard s.buffer.count<=4096,e==nil,!done else{s.close();return}
            s.readLocal(c)
        }
    }
}
final class FirstPair {
    let wire:Wire,mine=P256.KeyAgreement.PrivateKey()
    var challenge=Data(),reveal=Data(),candidate:SymmetricKey?,result:Data?,finished=false,stage=0
    init(host:String){
        wire=Wire(NWConnection(host:NWEndpoint.Host(host),port:18766,using:tcpParams()))
        reveal=mine.publicKey.x963Representation+randomBytes(32)
    }
    func run()->Data?{
        wire.onClose={[weak self] in self?.finished=true}
        wire.onFrame={[weak self] d in self?.accept(d)}
        wire.start()
        let deadline=Date().addingTimeInterval(105)
        while !finished,Date()<deadline { _=RunLoop.main.run(mode:.default,before:Date().addingTimeInterval(0.2)) }
        wire.close()
        return result
    }
    func accept(_ d:Data){
        do{
            switch stage {
            case 0:
                guard d.count==16 else{wire.close();return}
                challenge=d;stage=1
                wire.send(Data([0x50])+pairCommit(reveal))
            case 1:
                guard d.count==65 else{wire.close();return}
                let k=try pairKey(mine,d,challenge,reveal,d)
                candidate=k;stage=2
                print("首次配对码：\(pairCode(k))")
                print("请核对 iPad 弹窗号码，完全一致才点击允许。");fflush(stdout)
                wire.send(reveal)
            case 2:
                guard let k=candidate,try decrypt(d,k,challenge,2,0)==Data("APPROVED".utf8) else{wire.close();return}
                try saveVMTrust(keyData(k));stage=3
                wire.send(try encrypt(Data("SAVED".utf8),k,challenge,1,0))
            case 3:
                guard let k=candidate,try decrypt(d,k,challenge,2,1)==Data("DONE".utf8) else{wire.close();return}
                result=keyData(k);finished=true
                print("首次授权成功，已保存。下次无需密钥或配对码。");fflush(stdout)
            default:wire.close()
            }
        }catch{print("首次配对或保存失败：\(error)");wire.close()}
    }
}
@main struct Main {
    static func main(){
        let args=Array(CommandLine.arguments.dropFirst())
        if args==["--version"]{print("KeyBridgeSocketProxy Alpha 5.3");return}
        // CI-only local listener smoke test; no saved credentials or remote input.
        if args==["--test-listener"]{
            let p=Proxy(host:"127.0.0.1",key:randomBytes(32))
            do{try p.start();withExtendedLifetime(p){RunLoop.main.run()}}catch{print("启动失败：\(error)");exit(1)}
            return
        }
        if args==["--forget"]{
            do{try removeVMTrust();print("VM 本地授权已清除。请同时在 iPad 解除授权。")}catch{print("清除授权失败：\(error)")}
            return
        }
        guard args.count==1 else{print("用法：KeyBridgeSocketProxy <虚拟网关地址>");return}
        let host=args[0]
        var key=loadVMTrust()
        if key==nil{
            print("首次连接：请在 iPad 点击「首次配对虚拟 Mac」，然后核对六位码。");fflush(stdout)
            key=FirstPair(host:host).run()
        }else{print("已读取保存的 VM 授权，无需输入密钥。")}
        guard let k=key else{
            print("首次配对未完成。检查 iPad 已启动并开启配对；若仅一端已保存授权，请两端解除后重试。");return
        }
        let p=Proxy(host:host,key:k)
        do{try p.start();withExtendedLifetime(p){RunLoop.main.run()}}catch{print("启动失败：\(error)")}
    }
}
