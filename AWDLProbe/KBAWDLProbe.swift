import Foundation
import Network
import Dispatch
import Darwin
#if os(iOS)
import UIKit
#endif

// Standalone synthetic traffic. No keyboard, mouse, credentials, or KeyBridge configuration.
let type = "_kbawdl._udp"
let queue = DispatchQueue(label: "local.keybridge.awdl.probe")
var uiLog: ((String) -> Void)?
func log(_ s: String) { print(s); fflush(stdout); if let cb=uiLog { DispatchQueue.main.async {cb(s)} } }
func ms(_ a: UInt64, _ b: UInt64) -> Double { Double(b >= a ? b-a : 0)/1_000_000.0 }
func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
func pctl(_ x: [Double], _ p: Double) -> String {
    guard !x.isEmpty else { return "-" }
    let v=x.sorted(); return String(format:"%.2f",v[min(v.count-1,Int(Double(v.count-1)*p))])
}
func parameters() -> NWParameters {
    let p=NWParameters.udp
    p.includePeerToPeer=true
    return p
}
func pathNames(_ c:NWConnection) -> String {
    c.currentPath?.availableInterfaces.map { $0.name }.joined(separator:",") ?? "unknown"
}
func tokenValid(_ t:String)->Bool {
    t.count == 32 && t.allSatisfy { "0123456789abcdef".contains($0) }
}
func name(_ token:String)->String { "KB-AWDL-"+String(token.prefix(8)) }

final class Echo {
    let token:String
    var listener:NWListener?
    var clients:[ObjectIdentifier:NWConnection]=[:]
    var count=0, gaps=0, bursts=0
    var last:UInt64=0
    init(_ t:String){ token=t }
    func start() throws {
        let l=try NWListener(using:parameters())
        listener=l
        l.service=NWListener.Service(name:name(token),type:type,domain:"local.")
        l.stateUpdateHandler={[weak self] state in
            switch state {
            case .ready:
                log("Mac 监听已开启，服务：\(name(self?.token ?? ""))")
            case .failed(let e): log("监听失败：\(e)"); exit(1)
            default: break
            }
        }
        l.newConnectionHandler={[weak self] c in
            guard let self=self,self.clients.count<8 else { c.cancel(); return }
            let id=ObjectIdentifier(c); self.clients[id]=c
            c.stateUpdateHandler={[weak self, weak c] state in
                switch state {
                case .failed(_), .cancelled: self?.clients.removeValue(forKey:id)
                case .ready: if let c=c { log("新连接路径：\(pathNames(c))") }
                default: break
                }
            }
            c.start(queue:queue); self.receive(c)
        }
        l.start(queue:queue)
        queue.asyncAfter(deadline:.now()+180) { [weak self] in
            self?.finish();exit(0)
        }
    }
    func receive(_ c:NWConnection) {
        c.receiveMessage { [weak self, weak c] data,_,_,error in
            guard let self=self, let c=c else{return}
            if error != nil { c.cancel();return }
            if let d=data, d.count<=64, let s=String(data:d,encoding:.utf8) {
                let parts=s.split(separator:"|",omittingEmptySubsequences:false)
                if parts.count==3, parts[0]=="KBA1", parts[1]==self.token,
                   let seq=Int(parts[2]), (0..<1200).contains(seq) {
                    let t=now()
                    if self.last>0 {let dt=ms(self.last,t);if dt>20 && dt<100 {self.gaps+=1}; if dt<3 {self.bursts+=1}}
                    self.last=t;self.count+=1
                    // An authenticated test datagram is echoed without amplification.
                    c.send(content:d,completion:.contentProcessed { _ in })
                    if seq==1199 {self.finish()}
                }
            }
            self.receive(c)
        }
    }
    func finish() {log("Mac 已收到 \(count)；20–100ms间隔：\(gaps)；<3ms间隔：\(bursts)")}
}

final class Probe {
    let token:String
    let completion:()->Void
    var browser:NWBrowser?, connection:NWConnection?, timer:DispatchSourceTimer?
    var sent=0, starts:[Int:UInt64]=[:], received=Set<Int>(), rtt:[Double]=[]
    var started=false,finished=false
    init(_ t:String, completion:@escaping ()->Void){ token=t;self.completion=completion }
    func start() {
        guard !finished else{return}
        let b=NWBrowser(for:.bonjour(type:type,domain:"local."),using:parameters())
        browser=b
        b.stateUpdateHandler={[weak self] state in
            if case .failed(let e)=state {self?.finish("搜索失败：\(e)")}
            if case .waiting(let e)=state {log("正在等待点对点网络：\(e)")}
        }
        b.browseResultsChangedHandler={[weak self] results,_ in
            guard let self=self,self.connection==nil,!self.finished else{return}
            for result in results {
                guard case let .service(n,t,d,_)=result.endpoint,n==name(self.token),
                      let awdl=result.interfaces.first(where:{$0.name=="awdl0"}) else{continue}
                log("发现 awdl0 直连服务；不使用普通局域网地址。")
                let p=parameters();p.requiredInterface=awdl
                let endpoint=NWEndpoint.service(name:n,type:t,domain:d,interface:awdl)
                self.connect(NWConnection(to:endpoint,using:p));break
            }
        }
        b.start(queue:queue)
        queue.asyncAfter(deadline:.now()+35) { [weak self] in
            guard let self=self,!self.started,!self.finished else{return}
            self.finish("35秒内没有建立AWDL专用连接。未切换普通Wi-Fi。")
        }
    }
    func connect(_ c:NWConnection) {
        connection=c
        c.stateUpdateHandler={[weak self,weak c] state in
            guard let self=self,let c=c,!self.finished else{return}
            switch state {
            case .ready:
                guard c.currentPath?.availableInterfaces.contains(where:{$0.name=="awdl0"})==true else{
                    self.finish("无法验证awdl0路径，停止。");return
                }
                guard !self.started else{return}
                self.started=true;self.browser?.cancel()
                log("AWDL连接就绪，路径：\(pathNames(c))；开始10秒120Hz合成测试。")
                self.receive(c);self.send(c)
            case .failed(let e):self.finish("连接失败：\(e)")
            default: break
            }
        }
        c.start(queue:queue)
    }
    func receive(_ c:NWConnection) {
        c.receiveMessage {[weak self,weak c] data,_,_,error in
            guard let self=self,let c=c,!self.finished else{return}
            if let e=error{self.finish("接收失败：\(e)");return}
            if let d=data,let s=String(data:d,encoding:.utf8) {
                let fields=s.split(separator:"|")
                if fields.count==3,fields[0]=="KBA1",fields[1]==self.token,
                   let seq=Int(fields[2]),let start=self.starts[seq],self.received.insert(seq).inserted {
                    self.rtt.append(ms(start,now()))
                }
            }
            self.receive(c)
        }
    }
    func send(_ c:NWConnection) {
        let t=DispatchSource.makeTimerSource(queue:queue);timer=t
        t.schedule(deadline:.now(),repeating:.nanoseconds(8_333_333),leeway:.microseconds(500))
        t.setEventHandler {[weak self, weak c] in
            guard let self=self,let c=c,!self.finished else{return}
            let i=self.sent
            if i>=1200 {self.timer?.cancel();self.timer=nil;queue.asyncAfter(deadline:.now()+2){[weak self] in self?.finish()};return}
            let packet=Data("KBA1|\(self.token)|\(i)".utf8)
            self.starts[i]=now();self.sent+=1
            c.send(content:packet,completion:.contentProcessed{_ in})
        }
        t.resume()
        queue.asyncAfter(deadline:.now()+20){[weak self] in self?.finish("测试超时")}
    }
    func stop(){finish("手动停止")}
    func finish(_ reason:String?=nil) {
        guard !finished else{return}
        finished=true
        timer?.cancel();timer=nil;browser?.cancel();connection?.cancel()
        if let reason=reason {log(reason)}
        log("发送：\(sent)；回执：\(received.count)；RTT p50/p95/p99：\(pctl(rtt,0.5))/\(pctl(rtt,0.95))/\(pctl(rtt,0.99)) ms")
        completion()
    }
}
#if os(macOS)
@main struct MacEntry {
    static func main() {
let args=Array(CommandLine.arguments.dropFirst())
if args == ["listen"] {
    let token=UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()
    log("一次性测试码（输入iPad，不需发给任何人）：\(token)")
    let e=Echo(token)
    do{try e.start();withExtendedLifetime(e){dispatchMain()}}catch{log("启动失败：\(error)");exit(1)}
} else if args.count==2,args[0]=="probe",tokenValid(args[1]) {
    let p=Probe(args[1],completion:{exit(0)});p.start();withExtendedLifetime(p){dispatchMain()}
} else {
    log("用法：KBAWDLProbe listen | probe <一次性测试码>");exit(2)
}

    }
}
#else
final class ViewController:UIViewController {
    let input=UITextField()
    let output=UITextView()
    let startButton=UIButton(type:.system), stopButton=UIButton(type:.system), copyButton=UIButton(type:.system)
    var probe:Probe?
    override func viewDidLoad(){
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        let title=UILabel();title.text="KeyBridge AWDL 测试";title.font = .boldSystemFont(ofSize:25)
        let subtitle=UILabel();subtitle.numberOfLines=0
        subtitle.text="只发送合成坐标测试包。不会修改现有 KeyBridge、越狱、Wi-Fi 或虚拟机。请先启动实体 Mac 监听。"
        input.placeholder="输入实体 Mac 显示的32位测试码"
        input.borderStyle = .roundedRect
        input.autocorrectionType = .no;input.autocapitalizationType = .none;input.clearButtonMode = .whileEditing
        startButton.setTitle("开始120Hz直连测试",for:.normal)
        stopButton.setTitle("停止",for:.normal);stopButton.isEnabled=false
        copyButton.setTitle("复制结果",for:.normal)
        startButton.addTarget(self,action:#selector(startProbe),for:.touchUpInside)
        stopButton.addTarget(self,action:#selector(stopProbe),for:.touchUpInside)
        copyButton.addTarget(self,action:#selector(copyResult),for:.touchUpInside)
        let buttons=UIStackView(arrangedSubviews:[startButton,stopButton,copyButton]);buttons.axis = .horizontal;buttons.spacing=12;buttons.distribution = .fillEqually
        output.isEditable=false;output.font = .monospacedSystemFont(ofSize:15,weight:.regular)
        output.backgroundColor = .secondarySystemBackground
        let stack=UIStackView(arrangedSubviews:[title,subtitle,input,buttons,output])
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
        let token=(input.text ?? "").trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
        guard tokenValid(token) else{output.text="请输入完整的32位临时配对码。";return}
        view.endEditing(true);output.text="正在搜索 AWDL 服务…\n"
        startButton.isEnabled=false;stopButton.isEnabled=true
        let p=Probe(token){[weak self] in DispatchQueue.main.async{self?.probe=nil;self?.startButton.isEnabled=true;self?.stopButton.isEnabled=false}}
        probe=p;queue.async{p.start()}
    }
    @objc func stopProbe(){guard let p=probe else{return};queue.async{p.stop()}}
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
