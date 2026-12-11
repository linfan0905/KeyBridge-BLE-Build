import UIKit
import Foundation
@main final class AppDelegate:UIResponder,UIApplicationDelegate {
    var window:UIWindow?
    func application(_ application:UIApplication,didFinishLaunchingWithOptions options:[UIApplication.LaunchOptionsKey:Any]?=nil)->Bool {
        let w=UIWindow(frame:UIScreen.main.bounds);w.rootViewController=Screen();w.makeKeyAndVisible();window=w;return true
    }
}
final class Screen:UIViewController {
    var relay:IPadRelay?,bg:UIBackgroundTaskIdentifier = .invalid
    let status=UITextView(),code=UILabel()
    override func viewDidLoad(){
        super.viewDidLoad();view.backgroundColor = .systemBackground
        let title=UILabel();title.text="KeyBridge Socket BLE Alpha 5.3";title.font = .boldSystemFont(ofSize:21)
        refreshTrust();code.numberOfLines=0;code.font = .monospacedSystemFont(ofSize:15,weight:.regular)
        status.isEditable=false;status.font = .systemFont(ofSize:15);status.heightAnchor.constraint(greaterThanOrEqualToConstant:200).isActive=true
        let stack=UIStackView(arrangedSubviews:[title,code,button("首次配对虚拟 Mac",#selector(pair)),button("解除 VM 授权",#selector(revoke)),button("启动蓝牙与 Socket",#selector(start)),button("停止",#selector(stop)),status])
        stack.axis = .vertical;stack.spacing=12;stack.translatesAutoresizingMaskIntoConstraints=false;view.addSubview(stack)
        NSLayoutConstraint.activate([stack.topAnchor.constraint(equalTo:view.safeAreaLayoutGuide.topAnchor,constant:16),stack.leadingAnchor.constraint(equalTo:view.safeAreaLayoutGuide.leadingAnchor,constant:16),stack.trailingAnchor.constraint(equalTo:view.safeAreaLayoutGuide.trailingAnchor,constant:-16),stack.bottomAnchor.constraint(lessThanOrEqualTo:view.safeAreaLayoutGuide.bottomAnchor)])
        NotificationCenter.default.addObserver(self,selector:#selector(background),name:UIApplication.didEnterBackgroundNotification,object:nil)
        NotificationCenter.default.addObserver(self,selector:#selector(foreground),name:UIApplication.willEnterForegroundNotification,object:nil)
        log("无需共享目录。先启动实体 Mac BLE 程序。")
    }
    func button(_ name:String,_ sel:Selector)->UIButton {let b=UIButton(type:.system);b.setTitle(name,for:.normal);b.addTarget(self,action:sel,for:.touchUpInside);return b}
    func log(_ line:String){
        status.text=(status.text+"\n"+line).split(separator:"\n").suffix(40).joined(separator:"\n")
        status.scrollRangeToVisible(NSRange(location:max(0,(status.text as NSString).length-1),length:1))
    }
    func refreshTrust(){
        code.text=loadVMTrust()==nil ? "VM 尚未授权；首次核对六位配对码" : "VM 已授权；以后自动连接，无需密钥"
    }
    override func viewDidAppear(_ animated:Bool){
        super.viewDidAppear(animated)
        if !didAutoStart {didAutoStart=true;start()}
    }
    var didAutoStart=false
    @objc func start(){
        guard relay==nil else{return}
        let r=IPadRelay{[weak self] in self?.log($0)}
        relay=r
        r.pairChanged={[weak self] in self?.refreshTrust()}
        r.pairApproval={[weak self] number,answer in
            guard let s=self,s.presentedViewController==nil,UIApplication.shared.applicationState == .active else{answer(false);return}
            let a=UIAlertController(title:"虚拟 Mac 首次授权",message:"配对码：\(number)\n仅在虚拟 Mac 终端显示完全相同的号码时点击允许。",preferredStyle:.alert)
            a.addAction(UIAlertAction(title:"拒绝",style:.cancel){_ in answer(false)})
            a.addAction(UIAlertAction(title:"允许",style:.default){_ in answer(true)})
            s.present(a,animated:true)
        }
        refreshTrust()
    }
    @objc func pair(){start();relay?.armPairing()}
    @objc func revoke(){
        let a=UIAlertController(title:"解除虚拟 Mac 授权？",message:"仅解除 VM Socket 授权，不影响实体 Mac 蓝牙配对。",preferredStyle:.alert)
        a.addAction(UIAlertAction(title:"取消",style:.cancel))
        a.addAction(UIAlertAction(title:"解除",style:.destructive){[weak self] _ in
            guard let s=self else{return}
            do{
                if let r=s.relay{try r.revokeVM()}else{try removeVMTrust()}
                s.refreshTrust()
            }catch{s.log("解除授权失败")}
        })
        present(a,animated:true)
    }
    @objc func stop(){relay?.stop();relay=nil;foreground()}
    @objc func background(){
        guard relay != nil,bg == .invalid else{return}
        bg=UIApplication.shared.beginBackgroundTask(withName:"Socket BLE transition"){[weak self] in self?.log("后台执行时间到期；持续运行待验证");self?.foreground()}
        log("进入后台，申请短时后台运行")
    }
    @objc func foreground(){if bg != .invalid{UIApplication.shared.endBackgroundTask(bg);bg = .invalid};relay?.tick()}
}
