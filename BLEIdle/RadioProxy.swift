import Foundation
import Network
import CryptoKit
import CoreBluetooth
import Dispatch
// Ciphertext only on the local loopback. BLE permissions belong to the GUI
// app; the daemon holds the existing private pair and native capture.
let radioTCP:UInt16=18889,radioUDP:UInt16=18891
func agedPacket(_ d:Data,_ time:UInt64=monotonicNS())->Data{be(time)+d}
func freshPacket(_ d:Data,_ now:UInt64=monotonicNS())->Data?{
    guard d.count>8 else{return nil}
    let stamp=num(Data(d.prefix(8)))
    guard stamp<=now,now-stamp<=80_000_000 else{return nil}
    return Data(d.dropFirst(8))
}

#if os(iOS)
final class DaemonRadio{
    let key:SymmetricKey
    var listenerTCP:NWListener?,pipe:Framed?,udpClient:Datagram?,auth:BLEAuth?,parser=BLEFramer()
    var radioMTU=0,radioBusy=true,timer:DispatchSourceTimer?
    var onUp:(()->Void)?,onDown:(()->Void)?,onData:((UInt8,Data)->Void)?
    init(_ k:SymmetricKey){key=k}
    var ready:Bool{auth?.ready==true}
    var reliableIdle:Bool{!radioBusy && (pipe?.queued ?? 9999)<1024}
    var fastReady:Bool{ready && radioMTU>=25 && udpClient?.canSend==true}
    func start()throws{
        let l=try listener(radioTCP,false,false,"127.0.0.1");listenerTCP=l
        l.stateUpdateHandler={s in if case .ready=s{log("BLE app-only local listener ready")}else if case .failed(let e)=s{log("BLE local listener failed: \(e)")}}
        l.newConnectionHandler={[weak self] c in self?.accept(c)};l.start(queue:pointerQ)
        let t=DispatchSource.makeTimerSource(queue:pointerQ);timer=t;t.schedule(deadline:.now()+1,repeating:1)
        t.setEventHandler{[weak self] in
            guard let x=self,let a=x.auth else{return}
            if tick()-a.last>12{x.fail("BLE authenticated heartbeat expired")}
            else if a.ready{_ = x.send(6)}
        };t.resume()
    }
    func accept(_ c:NWConnection){
        if pipe != nil{c.cancel();return}
        let w=Framed(c,owner:pointerQ);pipe=w
        w.onFrame={[weak self,weak w] d in guard let x=self,x.pipe===w else{return};x.receive(d)}
        w.onClose={[weak self,weak w] in guard let x=self,x.pipe===w else{return};x.pipe=nil;x.clear()}
        w.start()
    }
    func clear(){
        let had=ready;auth=nil;parser=BLEFramer();radioMTU=0;radioBusy=true
        udpClient?.close();udpClient=nil
        if had{onDown?()}
    }
    func fail(_ reason:String){log(reason);pipe?.close()}
    func refreshIdleLink(){
        guard ready,let w=pipe,!w.closed else{return}
        log("BLE remote session ended; refreshing only KeyBridge Bluetooth connection")
        w.send(Data([0x18]))
    }
    func receive(_ data:Data){
        guard let type=data.first else{return}
        let body=Data(data.dropFirst())
        switch type{
        case 0x10:
            guard body.count==2 else{return}
            clear();radioMTU=Int(num(body));radioBusy=false
            let u=Datagram(connection("127.0.0.1",radioUDP,true),owner:pointerQ);udpClient=u;u.start()
            let a=BLEAuth(key,true);auth=a
            a.emit={[weak self] d in guard let x=self,let w=x.pipe,!w.closed,w.queued<65536 else{return false};w.send(Data([1])+bleFrame(d));return !w.closed}
            a.onUp={[weak self] in guard let x=self else{return};x.pipe?.send(Data([0x13]));log("BLE direct paired key verified through authorized app; fast MTU \(x.radioMTU)");x.onUp?()}
            a.onData={[weak self] k,d in self?.onData?(k,d)}
            a.onFail={[weak self] in self?.fail("BLE app auth send failed")}
            a.start()
        case 2:
            guard let a=auth else{return}
            do{for r in try parser.feed(body){try a.receive(r)}}catch{fail("BLE app auth verification failed")}
        case 0x11:clear()
        case 0x16:if body.count==1{radioBusy=body.first != 0}
        default:break
        }
    }
    @discardableResult func send(_ k:UInt8,_ d:Data=Data())->Bool{auth?.send(k,d) ?? false}
    func fastSend(_ d:Data)->Bool{
        guard fastReady,d.count<=radioMTU else{return false}
        return udpClient?.send(agedPacket(d)) ?? false
    }
}

// The iOS GUI process legitimately holds the Core Bluetooth permission.
// Its only network listener is on loopback; no secret leaves the daemon.
final class RadioApp:NSObject,CBCentralManagerDelegate,CBPeripheralDelegate{
    var manager:CBCentralManager!,peer:CBPeripheral?,control:CBCharacteristic?,notify:CBCharacteristic?,fast:CBCharacteristic?
    var pipe:Framed?,udpListener:NWListener?,udpPeer:Datagram?
    var pending=Data(),writing=false,subscribed=false,reportedBusy=false,started=tick(),nextScan=tick(),timer:DispatchSourceTimer?
    var latestNative:(Data,UInt64)?,latestGuest:(Data,UInt64)?
    var refreshing:UUID?
    var status:((String)->Void)?
    override init(){super.init()}
    func start(){
        pointerQ.async{[weak self] in guard let x=self else{return};x.startOnQueue()}
    }
    func resume(){pointerQ.async{[weak self] in self?.maintain()}}
    func startOnQueue(){
        if manager != nil{return}
        do{
            let l=try listener(radioUDP,true,false,"127.0.0.1");udpListener=l
            l.newConnectionHandler={[weak self] c in self?.acceptUDP(c)};l.start(queue:pointerQ)
        }catch{status?("本地触控板连接未就绪")}
        manager=CBCentralManager(delegate:self,queue:pointerQ)
        let t=DispatchSource.makeTimerSource(queue:pointerQ);timer=t;t.schedule(deadline:.now(),repeating:.milliseconds(500))
        t.setEventHandler{[weak self] in self?.maintain()};t.resume()
    }
    func maintain(){
        if pipe==nil{connectLocal()}
        guard let m=manager,m.state == .poweredOn,pipe?.isReady==true else{return}
        if peer==nil && tick()>=nextScan && !m.isScanning{scan()}
        else if peer != nil && refreshing==nil && !subscribed && tick()-started>18{fail("蓝牙连接超时，自动重试")}
        else{flushFast()}
    }
    func connectLocal(){
        guard pipe==nil else{return}
        let w=Framed(connection("127.0.0.1",radioTCP),owner:pointerQ);pipe=w
        w.onReady={[weak self] in guard let x=self else{return};x.maintain()}
        w.onFrame={[weak self,weak w] d in guard let x=self,x.pipe===w else{return}
            if d.first==1{
                guard x.subscribed else{return}
                let bytes=Data(d.dropFirst())
                if x.pending.count+bytes.count>65536{x.fail("蓝牙控制队列拥塞，自动恢复");return}
                x.pending.append(bytes);x.flush()
            }else if d.first==0x18,d.count==1{x.beginRefresh()}
            else if d.first==0x13{x.status?("蓝牙已认证 · 原生触控板直连\n可返回 Virtual Mac，无需配对码")}
        }
        w.onClose={[weak self,weak w] in guard let x=self,x.pipe===w else{return};x.pipe=nil;x.refreshing=nil;x.clear()
            if let p=x.peer{x.manager.cancelPeripheralConnection(p)}
            x.status?("等待本机加密后台，自动重连…")
        };w.start()
    }
    func sendLocal(_ t:UInt8,_ d:Data=Data()){pipe?.send(Data([t])+d)}
    func clear(){control=nil;notify=nil;fast=nil;subscribed=false;pending.removeAll();writing=false;latestNative=nil;latestGuest=nil;reportedBusy=false}
    func scan(){guard manager.state == .poweredOn,peer==nil,pipe?.isReady==true else{return};manager.scanForPeripherals(withServices:[bleService],options:nil);status?("正在搜索实体Mac蓝牙…")}
    func centralManagerDidUpdateState(_ c:CBCentralManager){
        if c.state == .poweredOn{maintain()}
        else{refreshing=nil;clear();peer=nil;sendLocal(0x11);status?(c.state == .unauthorized ? "请允许此App的蓝牙权限":"等待蓝牙开启")}
    }
    func centralManager(_ c:CBCentralManager,didDiscover p:CBPeripheral,advertisementData:[String:Any],rssi:NSNumber){
        guard peer==nil,pipe?.isReady==true else{return};c.stopScan();peer=p;p.delegate=self;started=tick();c.connect(p,options:nil)
    }
    func centralManager(_ c:CBCentralManager,didConnect p:CBPeripheral){guard p==peer else{c.cancelPeripheralConnection(p);return};p.discoverServices([bleService])}
    func centralManager(_ c:CBCentralManager,didFailToConnect p:CBPeripheral,error:Error?){down(p)}
    func centralManager(_ c:CBCentralManager,didDisconnectPeripheral p:CBPeripheral,error:Error?){down(p)}
    func beginRefresh(){
        guard refreshing==nil,subscribed,manager.state == .poweredOn,let p=peer else{return}
        refreshing=p.identifier
        subscribed=false;pending.removeAll();latestNative=nil;latestGuest=nil
        sendLocal(0x11)
        status?("已退出远程控制，自动刷新专用蓝牙…")
        // Explicitly unsubscribe first, releasing the Mac-side cryptographic
        // session before requesting the central's local disconnection.
        if let n=notify,n.isNotifying{p.setNotifyValue(false,for:n)}
        else{manager.cancelPeripheralConnection(p)}
        pointerQ.asyncAfter(deadline:.now()+1){[weak self,weak p] in
            guard let x=self,let p=p,x.peer==p,x.refreshing==p.identifier else{return}
            x.manager.cancelPeripheralConnection(p)
        }
    }
    func down(_ p:CBPeripheral){
        guard p==peer else{return}
        let planned=refreshing==p.identifier;refreshing=nil;peer=nil;clear();sendLocal(0x11)
        nextScan=tick()+(planned ? 2:1)
        status?("蓝牙短暂断开，自动重连…")
        if planned{
            // First reconnect the known peripheral (no scanning or code).
            // Ordinary scanning remains the fallback if it is unavailable.
            pointerQ.asyncAfter(deadline:.now()+0.45){[weak self] in
                guard let x=self,x.peer==nil,x.manager.state == .poweredOn,x.pipe?.isReady==true else{return}
                x.manager.stopScan();x.peer=p;p.delegate=x;x.started=tick()
                x.manager.connect(p,options:nil)
            }
        }
    }
    func fail(_ reason:String){status?(reason);if let p=peer{manager.cancelPeripheralConnection(p)}else{clear();sendLocal(0x11)}}
    func peripheral(_ p:CBPeripheral,didDiscoverServices error:Error?){
        guard p==peer,error==nil,let s=p.services?.first(where:{$0.uuid==bleService}) else{fail("蓝牙服务未找到");return}
        p.discoverCharacteristics([bleControl,bleNotify,bleFast],for:s)
    }
    func peripheral(_ p:CBPeripheral,didDiscoverCharacteristicsFor s:CBService,error:Error?){
        guard p==peer,error==nil,let w=s.characteristics?.first(where:{$0.uuid==bleControl}),
            let n=s.characteristics?.first(where:{$0.uuid==bleNotify}),let f=s.characteristics?.first(where:{$0.uuid==bleFast}) else{fail("蓝牙通道未找到");return}
        control=w;notify=n;fast=f;p.setNotifyValue(true,for:n)
    }
    func peripheral(_ p:CBPeripheral,didUpdateNotificationStateFor c:CBCharacteristic,error:Error?){
        if p==peer,c.uuid==bleNotify,refreshing==p.identifier{manager.cancelPeripheralConnection(p);return}
        guard p==peer,c.uuid==bleNotify,error==nil,c.isNotifying else{fail("蓝牙订阅失败");return}
        subscribed=true;status?("蓝牙链路已建立，正在验证旧配对…")
        let mtu=min(65535,p.maximumWriteValueLength(for:.withoutResponse))
        sendLocal(0x10,Data(be(UInt64(mtu)).suffix(2)))
    }
    func peripheral(_ p:CBPeripheral,didUpdateValueFor c:CBCharacteristic,error:Error?){
        if refreshing==p.identifier{return}
        guard p==peer,c.uuid==bleNotify,error==nil,let d=c.value else{fail("蓝牙通知异常");return}
        sendLocal(2,d)
        // Notifications wake an authorized bluetooth-central background app;
        // process the newest pending pointer before yielding.
        flushFast()
    }
    func busyState(){
        let busy=writing || !pending.isEmpty
        if busy != reportedBusy{reportedBusy=busy;sendLocal(0x16,Data([busy ? 1:0]))}
    }
    func flush(){
        guard !writing,!pending.isEmpty,let p=peer,let w=control else{busyState();return}
        let n=min(p.maximumWriteValueLength(for:.withResponse),pending.count);guard n>0 else{return}
        let d=Data(pending.prefix(n));pending.removeFirst(n);writing=true;busyState();p.writeValue(d,for:w,type:.withResponse)
    }
    func peripheral(_ p:CBPeripheral,didWriteValueFor c:CBCharacteristic,error:Error?){
        guard p==peer,c.uuid==bleControl,refreshing==nil else{return};writing=false
        if error != nil{fail("蓝牙写入异常")}else{flush()}
    }
    func acceptUDP(_ c:NWConnection){
        udpPeer?.close();let u=Datagram(c,owner:pointerQ);udpPeer=u
        u.onData={[weak self,weak u] d in guard let x=self,x.udpPeer===u,x.subscribed,let fresh=freshPacket(d) else{return}
            let stamp=num(Data(d.prefix(8)))
            if fresh.first==0x55 && fresh.count==25{x.latestNative=(fresh,stamp)}else{x.latestGuest=(fresh,stamp)}
            x.flushFast()
        }
        u.onClose={[weak self,weak u] in if let x=self,x.udpPeer===u{x.udpPeer=nil}}
        u.start()
    }
    func flushFast(){
        guard subscribed,let p=peer,let f=fast else{return}
        let time=monotonicNS()
        func send(_ value:inout (Data,UInt64)?){
            guard let (d,t)=value else{return}
            guard t<=time,time-t<=80_000_000,d.count<=p.maximumWriteValueLength(for:.withoutResponse) else{value=nil;return}
            guard p.canSendWriteWithoutResponse else{return}
            value=nil;p.writeValue(d,for:f,type:.withoutResponse)
        }
        send(&latestNative);send(&latestGuest)
    }
    func peripheralIsReady(toSendWriteWithoutResponse p:CBPeripheral){if p==peer{flushFast()}}
}
#endif
