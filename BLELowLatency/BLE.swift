import Foundation
import CoreBluetooth
import CryptoKit
import Network
import Dispatch

let bleService=CBUUID(string:"3BE1C0DF-6161-4B25-90CF-2F015B2C1001")
let bleControl=CBUUID(string:"3BE1C0DF-6161-4B25-90CF-2F015B2C1002")
let bleNotify=CBUUID(string:"3BE1C0DF-6161-4B25-90CF-2F015B2C1003")
let bleFast=CBUUID(string:"3BE1C0DF-6161-4B25-90CF-2F015B2C1004")
let maxBLEFrame=16384
struct BLEFramer{
    var buffer=Data()
    mutating func feed(_ d:Data)throws->[Data]{
        buffer.append(d);guard buffer.count<=65536 else{throw Fault.invalid}
        var result=[Data]()
        while buffer.count>=4{
            let n=Int(num(Data(buffer.prefix(4))))
            guard n>0,n<=maxBLEFrame else{throw Fault.invalid}
            if buffer.count<n+4{break}
            result.append(Data(buffer.dropFirst(4).prefix(n)));buffer=Data(buffer.dropFirst(4+n))
        }
        return result
    }
}
func bleFrame(_ d:Data)->Data{
    var n=UInt32(d.count).bigEndian
    var out=withUnsafeBytes(of:&n){Data($0)};out.append(d);return out
}
// Bootstrap from the existing, private iPad/Mac native pairing key. Fresh
// nonces, distinct KDF label and directional counters; no new code or trust.
final class BLEAuth{
    let master:SymmetricKey,ipad:Bool
    var client=Data(),server=Data(),session:SymmetricKey?
    var stage=0,tx:UInt64=0,rx:UInt64=0
    var last=tick()
    var ready:Bool{stage==4}
    var emit:((Data)->Bool)?,onUp:(()->Void)?,onData:((UInt8,Data)->Void)?,onFail:(()->Void)?
    init(_ k:SymmetricKey,_ ipad:Bool){master=k;self.ipad=ipad}
    func proof(_ type:UInt8,_ d:Data)->Data{nativeHMAC(master,Data("KeyBridge-BLE-direct-2026".utf8)+Data([type])+d)}
    func sign(_ type:UInt8,_ d:Data)->Data{Data([type])+d+proof(type,d)}
    func verified(_ d:Data,_ type:UInt8,_ length:Int)->Data?{
        guard d.count==length+33,d.first==type else{return nil}
        let body=Data(d.dropFirst().prefix(length))
        guard HMAC<SHA256>.isValidAuthenticationCode(Data(d.suffix(32)),authenticating:Data("KeyBridge-BLE-direct-2026".utf8)+Data([type])+body,using:master) else{return nil}
        return body
    }
    func derive(){session=HKDF<SHA256>.deriveKey(inputKeyMaterial:master,salt:client+server,info:Data("KeyBridge BLE direct record 1".utf8),outputByteCount:32)}
    func start(){
        guard ipad else{return}
        client=random(16);stage=1;last=tick()
        if emit?(sign(0x10,client)) != true{onFail?()}
    }
    func receive(_ d:Data)throws{
        if !ready{
            if !ipad,stage==0,let c=verified(d,0x10,16){
                client=c;server=random(16);derive();stage=2
                guard emit?(sign(0x11,client+server))==true else{throw Fault.invalid}
            }else if ipad,stage==1,let v=verified(d,0x11,32),v.prefix(16)==client{
                server=Data(v.suffix(16));derive();stage=3
                guard emit?(sign(0x12,client+server))==true else{throw Fault.invalid}
            }else if !ipad,stage==2,verified(d,0x12,32)==client+server{
                stage=4;last=tick()
                guard emit?(sign(0x13,client+server))==true else{throw Fault.invalid}
                onUp?()
            }else if ipad,stage==3,verified(d,0x13,32)==client+server{
                stage=4;last=tick();onUp?()
            }else{throw Fault.invalid}
            last=tick();return
        }
        guard let key=session,d.count>=38,d.first==0x20 else{throw Fault.invalid}
        let n=num(Data(d.dropFirst().prefix(8)))
        guard n==rx+1 else{throw Fault.invalid}
        let header=Data(d.prefix(9))
        let plain=try AES.GCM.open(AES.GCM.SealedBox(combined:Data(d.dropFirst(9))),using:key,authenticating:Data([ipad ? 2:1])+header)
        guard let kind=plain.first,(1...6).contains(kind) else{throw Fault.invalid}
        rx=n;last=tick();onData?(kind,Data(plain.dropFirst()))
    }
    @discardableResult func send(_ kind:UInt8,_ d:Data=Data())->Bool{
        guard ready,let key=session,d.count<=12000 else{return false}
        let n=tx+1,h=Data([0x20])+be(n)
        guard let box=try? AES.GCM.seal(Data([kind])+d,using:key,authenticating:Data([ipad ? 1:2])+h),let b=box.combined else{return false}
        guard emit?(h+b)==true else{return false};tx=n;return true
    }
}

#if os(iOS)
final class BLECentral:NSObject,CBCentralManagerDelegate,CBPeripheralDelegate {
    let key:SymmetricKey
    var manager:CBCentralManager!,peer:CBPeripheral?,control:CBCharacteristic?,notify:CBCharacteristic?,fast:CBCharacteristic?
    var auth:BLEAuth?,parser=BLEFramer(),pending=Data(),writing=false,started=tick(),retry=0
    var timer:DispatchSourceTimer?,nextScan=0.0,mtuWarned=false
    var onUp:(()->Void)?,onDown:(()->Void)?,onData:((UInt8,Data)->Void)?
    init(_ k:SymmetricKey){key=k;super.init()}
    func start(){
        manager=CBCentralManager(delegate:self,queue:pointerQ)
        let t=DispatchSource.makeTimerSource(queue:pointerQ);timer=t
        t.schedule(deadline:.now()+1,repeating:1);t.setEventHandler{[weak self] in self?.maintain()};t.resume()
    }
    var ready:Bool{auth?.ready==true}
    func maintain(){
        guard let m=manager,m.state == .poweredOn else{return}
        if peer==nil{if tick()>=nextScan,!m.isScanning{scan()};return}
        if let a=auth,a.ready{if tick()-a.last>12{fail("BLE heartbeat expired")}else{_ = send(6,Data())}}
        else if tick()-started>18{fail("BLE connection/handshake expired")}
    }
    func scan(){guard manager.state == .poweredOn,peer==nil else{return};manager.scanForPeripherals(withServices:[bleService],options:nil);log("BLE direct scanning")}
    func centralManagerDidUpdateState(_ c:CBCentralManager){
        if c.state == .poweredOn{scan()}else{clear();peer=nil;log("BLE state \(c.state.rawValue)")}
    }
    func centralManager(_ c:CBCentralManager,didDiscover p:CBPeripheral,advertisementData:[String:Any],rssi:NSNumber){
        guard peer==nil else{return};c.stopScan();peer=p;p.delegate=self;started=tick();c.connect(p,options:nil)
    }
    func centralManager(_ c:CBCentralManager,didConnect p:CBPeripheral){guard p==peer else{c.cancelPeripheralConnection(p);return};p.discoverServices([bleService])}
    func centralManager(_ c:CBCentralManager,didFailToConnect p:CBPeripheral,error:Error?){down(p)}
    func centralManager(_ c:CBCentralManager,didDisconnectPeripheral p:CBPeripheral,error:Error?){down(p)}
    func down(_ p:CBPeripheral){
        guard p==peer else{return};peer=nil;clear();retry=min(retry+1,4);nextScan=tick()+min(8,pow(2,Double(retry-1)));log("BLE direct disconnected; retrying")
    }
    func clear(){
        let had=auth?.ready==true
        auth=nil;control=nil;notify=nil;fast=nil;pending.removeAll();writing=false;parser=BLEFramer();mtuWarned=false
        if had{onDown?()}
    }
    func fail(_ reason:String){log(reason);if let p=peer{manager.cancelPeripheralConnection(p)}else{clear()}}
    func peripheral(_ p:CBPeripheral,didDiscoverServices error:Error?){
        guard p==peer,error==nil,let s=p.services?.first(where:{$0.uuid==bleService}) else{fail("BLE discover service failed");return}
        p.discoverCharacteristics([bleControl,bleNotify,bleFast],for:s)
    }
    func peripheral(_ p:CBPeripheral,didDiscoverCharacteristicsFor s:CBService,error:Error?){
        guard p==peer,error==nil,let w=s.characteristics?.first(where:{$0.uuid==bleControl}),
              let n=s.characteristics?.first(where:{$0.uuid==bleNotify}),let f=s.characteristics?.first(where:{$0.uuid==bleFast}) else{fail("BLE characteristics missing");return}
        control=w;notify=n;fast=f;p.setNotifyValue(true,for:n)
    }
    func peripheral(_ p:CBPeripheral,didUpdateNotificationStateFor ch:CBCharacteristic,error:Error?){
        guard p==peer,ch.uuid==bleNotify,error==nil,ch.isNotifying else{fail("BLE subscription failed");return}
        let a=BLEAuth(key,true);auth=a
        a.emit={[weak self] d in self?.enqueue(d) ?? false}
        a.onUp={[weak self] in guard let x=self else{return};x.retry=0;log("BLE direct paired key verified; no pairing code; fast MTU \(p.maximumWriteValueLength(for:.withoutResponse))");x.onUp?()}
        a.onData={[weak self] k,d in self?.onData?(k,d)}
        a.onFail={[weak self] in self?.fail("BLE auth emit failed")}
        a.start()
    }
    func enqueue(_ d:Data)->Bool{
        let f=bleFrame(d);guard pending.count+f.count<=65536 else{fail("BLE reliable queue limit");return false}
        pending.append(f);flush();return true
    }
    func flush(){
        guard !writing,!pending.isEmpty,let p=peer,let w=control else{return}
        let n=min(p.maximumWriteValueLength(for:.withResponse),pending.count);guard n>0 else{return}
        let d=Data(pending.prefix(n));pending.removeFirst(n);writing=true;p.writeValue(d,for:w,type:.withResponse)
    }
    func peripheral(_ p:CBPeripheral,didWriteValueFor c:CBCharacteristic,error:Error?){
        guard p==peer,c.uuid==bleControl else{return};writing=false
        if error != nil{fail("BLE reliable write failed")}else{flush()}
    }
    func peripheral(_ p:CBPeripheral,didUpdateValueFor c:CBCharacteristic,error:Error?){
        guard p==peer,c.uuid==bleNotify,error==nil,let d=c.value,let a=auth else{fail("BLE notification failed");return}
        do{for r in try parser.feed(d){try a.receive(r)}}catch{fail("BLE control authentication failed")}
    }
    func send(_ type:UInt8,_ bytes:Data=Data())->Bool{auth?.send(type,bytes) ?? false}
    var fastReady:Bool{ready && peer?.canSendWriteWithoutResponse==true && fast != nil}
    func fastSend(_ d:Data)->Bool{
        guard fastReady,let p=peer,let f=fast else{return false}
        guard d.count<=p.maximumWriteValueLength(for:.withoutResponse) else{
            if !mtuWarned{mtuWarned=true;log("BLE fast MTU too short for this packet; existing input fallback remains")}
            return false
        }
        p.writeValue(d,for:f,type:.withoutResponse);return true
    }
    func peripheralIsReady(toSendWriteWithoutResponse p:CBPeripheral){}
}
#endif

// Request the public CoreBluetooth low-latency preference; no forced
// reconnect or traffic injection. Throttle recovery requests on jitter.
struct BLELatencyPolicy{
    var lastRequest:Double = -10000,lastBeat:Double?,slowAt:Double?,slowCount=0
    mutating func request(_ now:Double,_ minInterval:Double)->Bool{
        guard now-lastRequest>=minInterval else{return false}
        lastRequest=now;return true
    }
    mutating func heartbeat(_ now:Double)->Bool{
        defer{lastBeat=now}
        guard let last=lastBeat else{return false}
        let gap=now-last
        if gap>1.8 && gap<12{
            if let prev=slowAt,now-prev<12{slowCount+=1}else{slowCount=1}
            slowAt=now
            if slowCount>=2,request(now,15){slowCount=0;return true}
        }else if gap<=1.8 && (slowAt.map{now-$0>12} ?? true){slowCount=0}
        return false
    }
}
#if os(macOS)
final class BLEPeripheral:NSObject,CBPeripheralManagerDelegate{
    let key:SymmetricKey
    var manager:CBPeripheralManager!,notifier:CBMutableCharacteristic?,peer:CBCentral?
    var parser=BLEFramer(),auth:BLEAuth?,pending=Data(),timer:DispatchSourceTimer?
    var latency=BLELatencyPolicy(),blockedSince:Double?,advertisingRetries=0
    var onUp:(()->Void)?,onDown:(()->Void)?,onData:((UInt8,Data)->Void)?,onFast:((Data)->Void)?
    init(_ k:SymmetricKey){key=k;super.init()}
    func start(){
        manager=CBPeripheralManager(delegate:self,queue:q)
        let t=DispatchSource.makeTimerSource(queue:q);timer=t;t.schedule(deadline:.now()+1,repeating:1)
        t.setEventHandler{[weak self] in guard let x=self,let a=x.auth else{return};if tick()-a.last>12{x.reset()}else if a.ready{_ = x.send(6,Data())}}
        t.resume()
    }
    func peripheralManagerDidUpdateState(_ p:CBPeripheralManager){
        guard p.state == .poweredOn else{reset(false);log("Bluetooth permission/state \(p.state.rawValue)");return}
        p.removeAllServices()
        let s=CBMutableService(type:bleService,primary:true)
        let w=CBMutableCharacteristic(type:bleControl,properties:[.write],value:nil,permissions:[.writeable])
        let n=CBMutableCharacteristic(type:bleNotify,properties:[.notify],value:nil,permissions:[])
        let f=CBMutableCharacteristic(type:bleFast,properties:[.writeWithoutResponse],value:nil,permissions:[.writeable])
        notifier=n;s.characteristics=[w,n,f];p.add(s)
    }
    func applyLowLatency(_ reason:String){
        guard let c=peer,manager.state == .poweredOn else{return}
        manager.setDesiredConnectionLatency(.low,for:c)
        log("BLE low latency requested: "+reason+" (system chooses actual interval)")
    }
    func requestLowLatency(_ reason:String,minInterval:Double){
        guard peer != nil,latency.request(tick(),minInterval) else{return}
        applyLowLatency(reason)
    }
    func observed(_ k:UInt8,_ d:Data){
        if k==6,latency.heartbeat(tick()){applyLowLatency("repeated delayed authenticated heartbeat")}
        onData?(k,d)
    }
    func peripheralManager(_ p:CBPeripheralManager,didAdd s:CBService,error:Error?){if error==nil{advertisingRetries=0;advertise()}else{log("BLE advertising service failed")}}
    func peripheralManagerDidStartAdvertising(_ p:CBPeripheralManager,error:Error?){
        if let e=error{
            log("BLE advertising failed: \(e)")
            if advertisingRetries<3,peer==nil{
                advertisingRetries+=1
                q.asyncAfter(deadline:.now()+2){[weak self] in self?.advertise()}
            }
        }else{advertisingRetries=0;log("BLE advertising confirmed by CoreBluetooth")}
    }
    func advertise(){guard manager.state == .poweredOn,peer==nil else{return};manager.startAdvertising([CBAdvertisementDataServiceUUIDsKey:[bleService],CBAdvertisementDataLocalNameKey:"KeyBridge Direct"]);log("BLE direct advertising")}
    func peripheralManager(_ p:CBPeripheralManager,central c:CBCentral,didSubscribeTo ch:CBCharacteristic){
        guard ch.uuid==bleNotify,peer==nil else{return};peer=c;p.stopAdvertising()
        latency=BLELatencyPolicy();blockedSince=nil;requestLowLatency("new subscription",minInterval:0)
        let a=BLEAuth(key,false);auth=a
        a.emit={[weak self] d in self?.enqueue(d) ?? false}
        a.onUp={[weak self,weak a] in
            guard let x=self,let a=a,x.auth===a else{return}
            log("BLE direct existing paired key verified");x.onUp?()
            q.asyncAfter(deadline:.now()+2){[weak self,weak a] in
                guard let y=self,let a=a,y.auth===a,a.ready else{return}
                y.requestLowLatency("authenticated connection settling",minInterval:1.5)
            }
        }
        a.onData={[weak self] k,d in self?.observed(k,d)}
        a.onFail={[weak self] in self?.reset()}
    }
    func peripheralManager(_ p:CBPeripheralManager,central c:CBCentral,didUnsubscribeFrom ch:CBCharacteristic){if peer?.identifier==c.identifier{reset()}}
    func reset(_ restart:Bool=true){
        let had=auth?.ready==true
        auth=nil;peer=nil;pending.removeAll();parser=BLEFramer();latency=BLELatencyPolicy();blockedSince=nil
        if had{onDown?()}
        if restart{advertise()}
    }
    func enqueue(_ d:Data)->Bool{
        let f=bleFrame(d);guard pending.count+f.count<=65536 else{reset();return false}
        pending.append(f);flush();return true
    }
    func flush(){
        guard let c=peer,let ch=notifier else{return}
        while !pending.isEmpty{
            let n=min(c.maximumUpdateValueLength,pending.count);guard n>0 else{return}
            let d=Data(pending.prefix(n))
            if !manager.updateValue(d,for:ch,onSubscribedCentrals:[c]){
                if blockedSince==nil{blockedSince=tick()}
                else if tick()-(blockedSince ?? tick())>0.25{requestLowLatency("notification backpressure",minInterval:15)}
                return
            }
            blockedSince=nil;pending.removeFirst(n)
        }
    }
    func peripheralManagerIsReady(toUpdateSubscribers p:CBPeripheralManager){flush()}
    func peripheralManager(_ p:CBPeripheralManager,didReceiveWrite writes:[CBATTRequest]){
        let reliable=writes.first(where:{$0.characteristic.uuid==bleControl})
        do{
            for r in writes{
                guard peer?.identifier==r.central.identifier,let d=r.value else{throw Fault.invalid}
                if r.characteristic.uuid==bleFast{
                    if auth?.ready==true{onFast?(d)}
                }else if r.characteristic.uuid==bleControl,let a=auth{
                    for record in try parser.feed(d){try a.receive(record)}
                }else{throw Fault.invalid}
            }
            if let r=reliable{p.respond(to:r,withResult:.success)}
        }catch{
            if let r=reliable{p.respond(to:r,withResult:.unlikelyError)}
            reset()
        }
    }
    func send(_ type:UInt8,_ bytes:Data=Data())->Bool{auth?.send(type,bytes) ?? false}
}
#endif
