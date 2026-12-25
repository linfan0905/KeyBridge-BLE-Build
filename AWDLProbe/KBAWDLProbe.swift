import Foundation
import Network
import Dispatch
import Darwin
#if os(iOS)
import UIKit
#endif

// Standalone synthetic traffic. No keyboard, mouse, credentials, or KeyBridge configuration.
let frameSize = 42
let queue = DispatchQueue(label: "local.keybridge.awdl.probe")
var uiLog: ((String) -> Void)?
func log(_ s: String) { print(s); fflush(stdout); if let cb=uiLog { DispatchQueue.main.async {cb(s)} } }
func ms(_ a: UInt64, _ b: UInt64) -> Double { Double(b >= a ? b-a : 0)/1_000_000.0 }
func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
func pctl(_ x: [Double], _ p: Double) -> String {
    guard !x.isEmpty else { return "-" }
    let v=x.sorted(); return String(format:"%.2f",v[min(v.count-1,Int(Double(v.count-1)*p))])
}
func parameters(_ tcp:Bool, _ peer:Bool = true) -> NWParameters {
    let p:NWParameters
    if tcp {let opt=NWProtocolTCP.Options();opt.noDelay=true;p=NWParameters(tls:nil,tcp:opt)}
    else {p=NWParameters.udp}
    p.includePeerToPeer=peer
    return p
}
func serviceType(_ tcp:Bool)->String {tcp ? "_kbawdl4._tcp":"_kbawdl4._udp"}
func label(_ tcp:Bool)->String {tcp ? "TCP":"UDP"}
func packet(_ token:String,_ seq:Int)->Data {
    Data(("KBA2|"+token+"|"+String(format:"%04d",seq)).utf8)
}
func decode(_ d:Data,_ token:String)->Int? {
    guard d.count==frameSize, let s=String(data:d,encoding:.utf8) else{return nil}
    let f=s.split(separator:"|",omittingEmptySubsequences:false)
    guard f.count==3,f[0]=="KBA2",f[1]==token,let n=Int(f[2]),(n==9999 || (0..<1200).contains(n)) else{return nil}
    return n
}
func readFrame(_ c:NWConnection,_ tcp:Bool,_ cb:@escaping (Data?,Bool,NWError?)->Void) {
    if tcp {c.receive(minimumIncompleteLength:frameSize,maximumLength:frameSize){d,_,complete,e in cb(d,complete,e)}}
    else {c.receiveMessage{d,_,_,e in cb(d,false,e)}}
}
func pathNames(_ c:NWConnection) -> String {
    c.currentPath?.availableInterfaces.map { $0.name }.joined(separator:",") ?? "unknown"
}
func tokenValid(_ t:String)->Bool {
    t.count == 32 && t.allSatisfy { "0123456789abcdef".contains($0) }
}
func name(_ token:String)->String { "KB-AWDL-"+token }
func probeNonce(_ service:String)->String? {
    let prefix="KB-AWDL-"
    guard service.hasPrefix(prefix) else{return nil}
    let t=String(service.dropFirst(prefix.count));return tokenValid(t) ? t:nil
}

final class Timing {
    var seen=Set<Int>(),last:UInt64=0,gaps=0,longGaps=0,bursts=0,maxGap=0.0
    func add(_ seq:Int) {
        guard seen.insert(seq).inserted else{return}
        let t=now()
        if last>0 {let dt=ms(last,t);maxGap=max(maxGap,dt);if dt>20{gaps+=1};if dt>=100{longGaps+=1};if dt<3{bursts+=1}}
        last=t
    }
    func report(_ label:String)->String {
        "\(label) iPad收到 \(seen.count)/1200；>20ms \(gaps)；>=100ms \(longGaps)；<3ms \(bursts)；最大间隔 \(String(format:"%.1f",maxGap))ms"
    }
}
final class Echo {
    let token:String
    var stopped=false
    var listeners:[NWListener]=[]
    var clients:[ObjectIdentifier:NWConnection]=[:]
    var timings:[ObjectIdentifier:Timing]=[:]
    var authenticated=Set<ObjectIdentifier>()
    init(_ t:String){token=t}
    func start() throws {
        for tcp in [true,false]{
            let l=try NWListener(using:parameters(tcp))
            listeners.append(l)
            l.service=NWListener.Service(name:name(token),type:serviceType(tcp),domain:"local.")
            l.stateUpdateHandler={state in
                switch state{
                case .ready:log("iPad \(label(tcp)) 监听已开启，端口 \(l.port?.rawValue ?? 0)")
                case .failed(let e):log("iPad \(label(tcp)) 监听失败：\(e)")
                default:break
                }
            }
            l.newConnectionHandler={[weak self] c in
                guard let self=self,!self.stopped,self.clients.count<8 else{c.cancel();return}
                let id=ObjectIdentifier(c);self.clients[id]=c;self.timings[id]=Timing()
                c.stateUpdateHandler={[weak self,weak c] state in
                    guard let self=self else{return}
                    switch state {
                    case .ready:if let c=c{log("iPad \(label(tcp)) 新连接：\(pathNames(c))")}
                    case .failed(let e):log("iPad \(label(tcp)) 连接失败：\(e)");self.close(id,tcp)
                    case .cancelled:self.close(id,tcp)
                    default:break
                    }
                }
                c.start(queue:queue);self.receive(c,tcp)
            }
            l.start(queue:queue)
        }
    }
    func stop() {
        guard !stopped else{return}
        stopped=true
        for l in listeners{l.cancel()}
        for c in clients.values{c.cancel()}
        listeners.removeAll();clients.removeAll();timings.removeAll();authenticated.removeAll()
        log("iPad 监听停止")
    }
    func close(_ id:ObjectIdentifier,_ tcp:Bool) {
        if let t=timings.removeValue(forKey:id),authenticated.contains(id){log(t.report(label(tcp)))}
        authenticated.remove(id);clients.removeValue(forKey:id)
    }
    func receive(_ c:NWConnection,_ tcp:Bool) {
        let id=ObjectIdentifier(c)
        readFrame(c,tcp){[weak self,weak c] d,complete,error in
            guard let self=self,let c=c,self.clients[id] != nil else{return}
            if let error=error{log("iPad \(label(tcp)) 接收失败：\(error)");c.cancel();return}
            if let d=d {
                if let n=decode(d,self.token){
                    if self.authenticated.insert(id).inserted{log("iPad \(label(tcp)) 已收到认证测试包，路径 \(pathNames(c))")}
                    if n != 9999{self.timings[id]?.add(n)}
                    c.send(content:d,completion:.contentProcessed{e in if let e=e{log("iPad \(label(tcp)) 回执发送失败：\(e)")}})
                    if n==1199{queue.asyncAfter(deadline:.now()+1){[weak self] in if let t=self?.timings[id]{log(t.report(label(tcp)))}}}
                }else if tcp{c.cancel();return}
            }
            if complete{c.cancel();return}
            self.receive(c,tcp)
        }
    }
}
final class Channel {
    let tcp:Bool, peer:Bool
    var tag:String { (peer ? "AWDL" : "局域网") + " " + label(tcp) }
    var token:String
    let done:()->Void
    var browser:NWBrowser?,conn:NWConnection?,timer:DispatchSourceTimer?
    var started=false,finished=false,handshake=false,tries=0,sent=0,errors=0
    var starts:[Int:UInt64]=[:],received=Set<Int>(),rtt:[Double]=[]
    init(_ tcp:Bool,_ peer:Bool,_ token:String,done:@escaping ()->Void){self.tcp=tcp;self.peer=peer;self.token=token;self.done=done}
    func start() {
        log("正在搜索 \(tag) iPad 服务…")
        let b=NWBrowser(for:.bonjour(type:serviceType(tcp),domain:"local."),using:parameters(tcp,peer))
        browser=b
        b.stateUpdateHandler={[weak self] state in
            guard let self=self,!self.finished,self.conn==nil else{return}
            switch state{case .failed(let e):self.finish("搜索失败：\(e)");case .waiting(let e):log("\(self.tag) 等待：\(e)");default:break}
        }
        b.browseResultsChangedHandler={[weak self,weak b] results,_ in
            guard let self=self,self.conn==nil,!self.finished else{return}
            // This is a synthetic echo probe, not an input authorization service.
            // A random session nonce in the Bonjour name identifies the matching two listeners automatically.
            let matches=results.compactMap { result -> (String,String,String,NWInterface,String)? in
                guard case let .service(n,t,d,_)=result.endpoint,let nonce=probeNonce(n),
                      (self.token.isEmpty || self.token==nonce),
                      let intf=result.interfaces.first(where:{ self.peer ? $0.name=="awdl0" : ($0.name != "awdl0" && ($0.type == .wifi || $0.type == .wiredEthernet)) }) else{return nil}
                return (n,t,d,intf,nonce)
            }
            if Set(matches.map{$0.4}).count>1 {
                self.finish("找到多个测试 iPad，请只保留一台运行");return
            }
            guard let (n,t,d,intf,nonce)=matches.first else{return}
            self.token=nonce
            log("\(self.tag) 自动发现 iPad，接口 \(intf.name)")
            let p=parameters(self.tcp,self.peer);p.requiredInterface=intf
            b?.cancel();self.browser=nil
            self.connect(NWConnection(to:.service(name:n,type:t,domain:d,interface:intf),using:p),expected:intf.name)
        }
        b.start(queue:queue)
        queue.asyncAfter(deadline:.now()+25){[weak self] in if let s=self,!s.started,!s.finished{s.finish("25秒内未建立路径")}}
    }
    func connect(_ c:NWConnection,expected:String) {
        conn=c
        c.stateUpdateHandler={[weak self,weak c] state in
            guard let self=self,let c=c,!self.finished else{return}
            switch state {
            case .ready:
                guard !self.started else{return}
                guard c.currentPath?.availableInterfaces.contains(where:{$0.name==expected})==true else{self.finish("无法验证接口 \(expected)");return}
                self.started=true
                log("\(self.tag) 路径 \(pathNames(c))，等待真实回执")
                self.receive(c);self.hello(c)
            case .failed(let e):self.finish("连接失败：\(e)")
            case .waiting(let e):log("\(self.tag) 连接等待：\(e)")
            default:break
            }
        }
        c.start(queue:queue)
    }
    func hello(_ c:NWConnection) {
        guard !finished,!handshake else{return}
        if tries>=10{finish("路径已就绪但握手无回执");return}
        tries+=1;sendPacket(c,9999)
        queue.asyncAfter(deadline:.now()+0.5){[weak self,weak c] in if let s=self,let c=c{s.hello(c)}}
    }
    func sendPacket(_ c:NWConnection,_ seq:Int) {
        c.send(content:packet(token,seq),completion:.contentProcessed{[weak self] e in
            guard let s=self,!s.finished,let e=e else{return};s.errors+=1
            if s.errors<=3{log("\(s.tag) 发送错误：\(e)")}
        })
    }
    func receive(_ c:NWConnection) {
        readFrame(c,tcp){[weak self,weak c] d,complete,error in
            guard let s=self,let c=c,!s.finished else{return}
            if let e=error{s.finish("接收失败：\(e)");return}
            if let d=d,let seq=decode(d,s.token){
                if seq==9999,!s.handshake{
                    s.handshake=true;log("\(s.tag) 真实握手成功，开始120Hz测试")
                    s.sendTest(c)
                }else if let start=s.starts[seq],s.received.insert(seq).inserted{s.rtt.append(ms(start,now()))}
            }
            if complete{s.finish("对端关闭");return}
            s.receive(c)
        }
    }
    func sendTest(_ c:NWConnection) {
        let t=DispatchSource.makeTimerSource(queue:queue);timer=t
        t.schedule(deadline:.now(),repeating:.nanoseconds(8_333_333),leeway:.microseconds(500))
        t.setEventHandler{[weak self,weak c] in
            guard let s=self,let c=c,!s.finished else{return}
            let i=s.sent
            if i>=1200 {s.timer?.cancel();s.timer=nil;queue.asyncAfter(deadline:.now()+2){[weak s] in s?.finish()};return}
            s.starts[i]=now();s.sent+=1;s.sendPacket(c,i)
        }
        t.resume()
        queue.asyncAfter(deadline:.now()+25){[weak self] in if let s=self,!s.finished{s.finish("测试超时")}}
    }
    func finish(_ reason:String?=nil) {
        guard !finished else{return}
        finished=true;timer?.cancel();timer=nil
        if let r=reason{log("\(tag) \(r)")}
        log("\(tag) 握手 \(handshake ? "成功":"失败")；发送 \(sent)；回执 \(received.count)；发送错误 \(errors)；RTT p50/p95/p99 \(pctl(rtt,0.5))/\(pctl(rtt,0.95))/\(pctl(rtt,0.99))ms")
        browser?.cancel();conn?.cancel();done()
    }
    func close(){finished=true;timer?.cancel();timer=nil;browser?.cancel();conn?.cancel()}
}
final class Probe {
    let completion:()->Void
    var channels:[Channel]=[],finished=false
    var token=""
    let modes:[(Bool,Bool)]=[(true,true),(false,true),(true,false),(false,false)]
    init(completion:@escaping ()->Void){self.completion=completion}
    func start(){next()}
    func next(){
        guard !finished else{return}
        if let previous=channels.last,!previous.token.isEmpty{token=previous.token}
        if channels.count==modes.count{stop();return}
        let (tcp,peer)=modes[channels.count]
        let c=Channel(tcp,peer,token){[weak self] in self?.next()}
        channels.append(c);c.start()
    }
    func stop(){
        guard !finished else{return}
        finished=true;for c in channels{c.close()}
        for c in channels{log("汇总 \(c.tag): 握手 \(c.handshake ? "成功":"失败")，回执 \(c.received.count)/\(c.sent)，RTT p95 \(pctl(c.rtt,0.95)) ms")}
        log("四通道测试结束");completion()
    }
}
#if os(macOS)
@main struct MacEntry {
    static func main() {
let args=Array(CommandLine.arguments.dropFirst())
if args == ["--selftest"] {
    let t=String(repeating:"a",count:32)
    for i in [0,1,1199,9999] { precondition(packet(t,i).count==42);precondition(decode(packet(t,i),t)==i) }
    precondition(decode(packet(t,3),String(repeating:"b",count:32))==nil)
    precondition(decode(packet(t,1200),t)==nil)
    precondition(probeNonce(name(t))==t && probeNonce("KB-AWDL-invalid")==nil)
    log("Synthetic frame test passed");return
}
if args == ["listen"] || args == ["probe"] {
    log("AWDL 0.4 反向连接：Mac 主动连接 iPad，另测局域网对照。")
    let p=Probe(completion:{exit(0)});p.start();withExtendedLifetime(p){dispatchMain()}
} else {log("用法：KBAWDLProbe probe");exit(2)}

    }
}
#else
final class ViewController:UIViewController {
        let output=UITextView()
    let startButton=UIButton(type:.system), stopButton=UIButton(type:.system), copyButton=UIButton(type:.system)
    var server:Echo?
    var previousIdle=false
    override func viewDidLoad(){
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        let title=UILabel();title.text="KeyBridge AWDL 反向连接 0.4";title.font = .boldSystemFont(ofSize:25)
        let subtitle=UILabel();subtitle.numberOfLines=0
        subtitle.text="只发送合成坐标测试包。不会修改现有 KeyBridge、越狱、Wi-Fi 或虚拟机。先在 iPad 点击开启监听，再在实体 Mac 开始测试。不要锁屏或切换应用；无需配对码。"
        startButton.setTitle("开启 iPad 监听",for:.normal)
        stopButton.setTitle("停止",for:.normal);stopButton.isEnabled=false
        copyButton.setTitle("复制结果",for:.normal)
        startButton.addTarget(self,action:#selector(startProbe),for:.touchUpInside)
        stopButton.addTarget(self,action:#selector(stopProbe),for:.touchUpInside)
        copyButton.addTarget(self,action:#selector(copyResult),for:.touchUpInside)
        let buttons=UIStackView(arrangedSubviews:[startButton,stopButton,copyButton]);buttons.axis = .horizontal;buttons.spacing=12;buttons.distribution = .fillEqually
        output.isEditable=false;output.font = .monospacedSystemFont(ofSize:15,weight:.regular)
        output.backgroundColor = .secondarySystemBackground
        let stack=UIStackView(arrangedSubviews:[title,subtitle,buttons,output])
        stack.axis = .vertical;stack.spacing=14;stack.translatesAutoresizingMaskIntoConstraints=false
        view.addSubview(stack)
        NSLayoutConstraint.activate([stack.topAnchor.constraint(equalTo:view.safeAreaLayoutGuide.topAnchor,constant:24),stack.leadingAnchor.constraint(equalTo:view.safeAreaLayoutGuide.leadingAnchor,constant:24),stack.trailingAnchor.constraint(equalTo:view.safeAreaLayoutGuide.trailingAnchor,constant:-24),stack.bottomAnchor.constraint(equalTo:view.safeAreaLayoutGuide.bottomAnchor,constant:-24),output.heightAnchor.constraint(greaterThanOrEqualToConstant:160)])
        uiLog={[weak self] line in
            guard let self=self else{return}
            self.output.text += line+"\n"
            if !self.output.text.isEmpty {self.output.scrollRangeToVisible(NSRange(location:(self.output.text as NSString).length-1,length:1))}
        }
    }
    @objc func startProbe(){
        view.endEditing(true);output.text="准备 iPad 监听…\n"
        startButton.isEnabled=false;stopButton.isEnabled=true
        let token=UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()
        let e=Echo(token);server=e
        previousIdle=UIApplication.shared.isIdleTimerDisabled
        UIApplication.shared.isIdleTimerDisabled=true
        queue.async{[weak self] in do{try e.start();log("现在可在实体 Mac 开始测试")}catch{log("监听启动失败：\(error)");e.stop();DispatchQueue.main.async{if let self=self{UIApplication.shared.isIdleTimerDisabled=self.previousIdle};self?.server=nil;self?.startButton.isEnabled=true;self?.stopButton.isEnabled=false}}}
    }
    @objc func stopProbe(){guard let e=server else{return};server=nil;UIApplication.shared.isIdleTimerDisabled=previousIdle;queue.async{e.stop()};startButton.isEnabled=true;stopButton.isEnabled=false}
    @objc func copyResult(){UIPasteboard.general.string=output.text}
}
@UIApplicationMain
final class AppDelegate:UIResponder, UIApplicationDelegate {
    var window:UIWindow?
    func application(_ application:UIApplication,didFinishLaunchingWithOptions launchOptions:[UIApplication.LaunchOptionsKey:Any]?=nil)->Bool {
        let w=UIWindow(frame:UIScreen.main.bounds);window=w;w.rootViewController=ViewController();w.makeKeyAndVisible();return true
    }
}
#endif
