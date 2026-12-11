import Foundation
import CoreBluetooth
import CryptoKit
import UIKit
import Security
import Network

private let keychainService = "local.keybridge.ble.alpha2"
private let keychainAccount = "trusted-mac"
// Main-queue-only cache. A failed persistence operation must never invalidate
// an already verified pairing. Never put credentials in the VM mailbox.
private var memoryTrust: TrustedPeer?
private func localTrustURL() throws -> URL {
    let fm = FileManager.default
    let base = try fm.url(for:.applicationSupportDirectory,in:.userDomainMask,
                          appropriateFor:nil,create:true)
    let dir = base.appendingPathComponent("KeyBridgeBLE-Private",isDirectory:true)
    try fm.createDirectory(at:dir,withIntermediateDirectories:true,
                           attributes:[.posixPermissions:0o700])
    try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:dir.path)
    return dir.appendingPathComponent("trusted-mac.json")
}
private func decodeTrust(_ bytes:Data) -> TrustedPeer? {
    guard let peer=try? JSONDecoder().decode(TrustedPeer.self,from:bytes),
          validID(peer.id),keyFrom(peer.secret) != nil else { return nil }
    return peer
}
private func readTrustedMac() -> TrustedPeer? {
    if let peer=memoryTrust { return peer }
    // A fallback file is newer than any Keychain record whose update failed.
    if let url=try? localTrustURL(),let bytes=try? Data(contentsOf:url),
       let peer=decodeTrust(bytes) { return peer }
    let query:[String:Any] = [
        kSecClass as String:kSecClassGenericPassword,
        kSecAttrService as String:keychainService,
        kSecAttrAccount as String:keychainAccount,
        kSecMatchLimit as String:kSecMatchLimitOne,
        kSecReturnData as String:true
    ]
    var item:CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary,&item)==errSecSuccess,
          let bytes=item as? Data else { return nil }
    return decodeTrust(bytes)
}
private func saveTrustedMac(_ peer:TrustedPeer) -> String {
    memoryTrust=peer
    guard let data=try? JSONEncoder().encode(peer) else {
        return "授权仅保存在本次 App 运行内存；退出 App 后需要重新确认"
    }
    let query:[String:Any] = [
        kSecClass as String:kSecClassGenericPassword,
        kSecAttrService as String:keychainService,
        kSecAttrAccount as String:keychainAccount
    ]
    let attrs:[String:Any] = [kSecValueData as String:data,
        kSecAttrAccessible as String:kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
    var status=SecItemUpdate(query as CFDictionary,attrs as CFDictionary)
    if status==errSecItemNotFound {
        var add=query
        for (k,v) in attrs { add[k]=v }
        status=SecItemAdd(add as CFDictionary,nil)
    }
    if status==errSecSuccess {
        if let url=try? localTrustURL() { try? FileManager.default.removeItem(at:url) }
        return "授权已保存到系统钥匙串"
    }
    // Rootful jailbreak apps may lack a usable Keychain access group.
    // Use local app-support storage with file protection and restrictive
    // permissions; do not write the secret to the shared VM directory.
    do {
        let url=try localTrustURL()
        try data.write(to:url,options:[.atomic,.completeFileProtectionUntilFirstUserAuthentication])
        try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:url.path)
        guard let check=try? Data(contentsOf:url),check==data else {
            throw NSError(domain:"Trust file verification",code:1)
        }
        return "钥匙串不可用（OSStatus \(status)）；授权已保存到本地受保护文件"
    } catch {
        if let url=try? localTrustURL() { try? FileManager.default.removeItem(at:url) }
        return "钥匙串不可用（OSStatus \(status)），本地保存失败；授权保留在内存，退出 App 后需重新确认"
    }
}

final class IPadRelay:NSObject,CBCentralManagerDelegate,CBPeripheralDelegate {
    var vmKey:SymmetricKey?=loadVMTrust().map{SymmetricKey(data:$0)}
    var pairUntil:TimeInterval=0, pairStage=0
    var pairMine:P256.KeyAgreement.PrivateKey?, pairDigest=Data(), pairCandidate:SymmetricKey?
    var pairApproval:((String,@escaping (Bool)->Void)->Void)?
    var pairChanged:(()->Void)?
    var listener:NWListener?, vm:Wire?, vmChallenge=Data(), vmIn:UInt64=0, vmOut:UInt64=0
    var vmAuthenticated=false, vmLast=monotonic()
    let log:(String)->Void
    var manager:CBCentralManager!
    var peripheral:CBPeripheral?, writer:CBCharacteristic?,notifier:CBCharacteristic?,fastWriter:CBCharacteristic?
    var framer=Framer(),pending=Data(),writing=false
    var trust:TrustedPeer?=readTrustedMac()
    var candidatePrivate:P256.KeyAgreement.PrivateKey?
    var candidateSecret:SymmetricKey?
    var key:SymmetricKey?
    var clientID="",resumeNonce="",challenge="",session=""
    var stage="idle",channel="",waitingReset=false
    var incoming:UInt64=0,outgoing:UInt64=0
    var timer:Timer?
    var last=monotonic(),lastSend=monotonic(),started=monotonic()
    var stopped=false,pairRejected=false,retries=0

    init(log:@escaping (String)->Void) {
        self.log=log
        super.init()

        if trust != nil { log("[BLE] 已保存 Mac 授权；自动连接，无需密码") }
        else { log("[BLE] 首次连接需核对配对码，在实体 Mac 点击允许") }
        manager=CBCentralManager(delegate:self,queue:.main)
        startListener()
        timer=Timer.scheduledTimer(withTimeInterval:0.25,repeats:true) { [weak self] _ in
            self?.tick()
        }
        if let timer=timer { RunLoop.main.add(timer,forMode:.common) }
    }
    func stop() {
        stopped=true
        listener?.cancel();listener=nil;vm?.close()
        timer?.invalidate();timer=nil
        manager.stopScan()
        if let p=peripheral { manager.cancelPeripheralConnection(p) }
        clear()
        log("[BLE] 已停止")
    }
    func clear() {
        vm?.close()
        writer=nil;notifier=nil;fastWriter=nil;pending.removeAll();writing=false;framer=Framer()
        candidatePrivate=nil;candidateSecret=nil;key=nil
        clientID="";resumeNonce="";challenge="";session="";stage="idle"
        incoming=0;outgoing=0;channel="";waitingReset=false
    }
    func scan() {
        guard !stopped,!pairRejected,manager.state == .poweredOn,peripheral == nil else { return }
        manager.stopScan()
        manager.scanForPeripherals(withServices:[serviceID],options:nil)
        log("[BLE] 搜索实体 Mac 蓝牙中继…")
    }
    func centralManagerDidUpdateState(_ central:CBCentralManager) {
        if central.state == .poweredOn { scan() }
        else {
            clear();peripheral=nil
            log("[BLE] 蓝牙不可用，状态 \(central.state.rawValue)")
        }
    }
    func centralManager(_ central:CBCentralManager,didDiscover p:CBPeripheral,
                        advertisementData:[String:Any],rssi:NSNumber) {
        guard !stopped,!pairRejected,peripheral==nil else { return }
        central.stopScan()
        peripheral=p;p.delegate=self
        started=monotonic()
        log("[BLE] 找到 Mac，正在建立链路…")
        central.connect(p,options:nil)
    }
    func centralManager(_ central:CBCentralManager,didConnect p:CBPeripheral) {
        guard p==peripheral,!stopped else {
            central.cancelPeripheralConnection(p);return
        }
        log("[BLE] 链路已连接，正在发现服务…")
        p.discoverServices([serviceID])
    }
    func centralManager(_ central:CBCentralManager,didFailToConnect p:CBPeripheral,error:Error?) {
        disconnected(p,error:error)
    }
    func centralManager(_ central:CBCentralManager,didDisconnectPeripheral p:CBPeripheral,error:Error?) {
        disconnected(p,error:error)
    }
    func disconnected(_ p:CBPeripheral,error:Error?) {
        guard p==peripheral else { return }
        peripheral=nil
        clear()
        if let e=error { log("[BLE] 断开: \(e.localizedDescription)") }
        else { log("[BLE] 蓝牙断开，准备重连（VM 需重新切换控制）") }
        if stopped || pairRejected { return }
        retries=min(retries+1,5)
        let delay=min(20.0,Double(1 << min(retries-1,4)))
        DispatchQueue.main.asyncAfter(deadline:.now()+delay) { [weak self] in
            self?.scan()
        }
    }
    func fail(_ reason:String) {
        log("[BLE] 会话失败: \(reason)")
        vm?.close()
        if let p=peripheral { manager.cancelPeripheralConnection(p) }
        else { scan() }
    }
    func peripheral(_ p:CBPeripheral,didDiscoverServices error:Error?) {
        guard let s=p.services?.first(where:{$0.uuid==serviceID}),error==nil else {
            fail("发现服务: \(error?.localizedDescription ?? "无服务")");return
        }
        p.discoverCharacteristics(nil,for:s)
    }
    func peripheral(_ p:CBPeripheral,didDiscoverCharacteristicsFor service:CBService,error:Error?) {
        guard error==nil,
              let w=service.characteristics?.first(where:{$0.uuid==writeID}),
              let n=service.characteristics?.first(where:{$0.uuid==notifyID}) else {
            fail("查找 GATT 特征: \(error?.localizedDescription ?? "缺少特征")");return
        }
        writer=w;notifier=n
        fastWriter=service.characteristics?.first(where:{$0.uuid==fastWriteID && $0.properties.contains(.writeWithoutResponse)})
        log("[BLE] 正在订阅 Mac 通知特征…")
        p.setNotifyValue(true,for:n)
    }
    func peripheral(_ p:CBPeripheral,didUpdateNotificationStateFor c:CBCharacteristic,error:Error?) {
        guard p==peripheral,error==nil,c.isNotifying,c.uuid==notifyID else {
            fail("订阅通知: \(error?.localizedDescription ?? "未订阅")");return
        }
        started=monotonic()
        if let t=trust {
            clientID=t.id
            resumeNonce=sessionID()
            stage="resuming"
            log("[BLE] 已保存授权，进行加密重连…")
            sendControl(Control(kind:"resume",id:clientID,nonce:resumeNonce))
        } else {
            startPair()
        }
    }
    func startPair() {
        let mine=P256.KeyAgreement.PrivateKey()
        candidatePrivate=mine
        clientID=trust?.id ?? sessionID()
        stage="pairing"
        log("[BLE] 正在协商首次配对，请查看 Mac 弹窗")
        sendControl(Control(kind:"pair",id:clientID,
                            pub:mine.publicKey.x963Representation.base64EncodedString()))
    }
    func sendControl(_ c:Control) {
        do {
            pending.append(try encodeControl(c))
            guard pending.count<=131072 else { fail("控制队列溢出");return }
            flush()
        } catch { fail("控制数据编码: \(error)") }
    }
    func beginHello() {
        guard key != nil else { fail("握手密钥缺失");return }
        stage="await-hello"
        challenge=sessionID()
        last=monotonic()
        log("[BLE] 验证加密会话…")
        emit(Packet(kind:"hello",session:challenge,seq:0))
    }
    func control(_ c:Control) throws {
        if c.kind=="pair-required",stage=="resuming" {
            trust=nil // The Mac has forgotten this iPad; require a fresh approval.
            startPair()
            return
        }
        if c.kind=="resume-ok",stage=="resuming" {
            guard validID(c.nonce),let t=trust,
                  let paired=keyFrom(t.secret),validID(resumeNonce) else {
                throw NSError(domain:"Invalid resume response",code:1)
            }
            key=makeSessionKey(paired,ipadNonce:resumeNonce,macNonce:c.nonce)
            beginHello()
            return
        }
        if c.kind=="pair-challenge",stage=="pairing" {
            guard let raw=Data(base64Encoded:c.pub),raw.count==65,
                  let mine=candidatePrivate else {
                throw NSError(domain:"Pairing challenge invalid",code:1)
            }
            let publicKey=try P256.KeyAgreement.PublicKey(x963Representation:raw)
            let shared=try mine.sharedSecretFromKeyAgreement(with:publicKey)
            candidateSecret=makePairSecret(shared)
            stage="await-user"
            log("[BLE] 配对码 \(pairingCode(candidateSecret!))。核对 Mac 弹窗号码，确认一致后在 Mac 点击允许。")
            return
        }
        if c.kind=="pair-denied" {
            pairRejected=true
            log("[BLE] Mac 未批准本次配对。请点击「停止」后重新启动才能再请求。")
            if let p=peripheral { manager.cancelPeripheralConnection(p) }
            return
        }
        throw NSError(domain:"Unexpected BLE control: \(c.kind)",code:1)
    }
    func emit(_ packet:Packet) {
        guard let k=key else { fail("没有加密会话");return }
        do {
            pending.append(try seal(packet,k,"ipad-to-mac",compact:stage=="active" && fastWriter != nil))
            guard pending.count<=131072 else { fail("发送队列过大");return }
            lastSend=monotonic()
            flush()
        } catch { fail("加密数据编码: \(error)") }
    }
    func flush() {
        guard !writing,!pending.isEmpty,let p=peripheral,let w=writer else { return }
        if stage=="active",let fast=fastWriter {
            // The reliable hello must have completed before switching characteristics.
            // Never drop or reorder encrypted bytes; close on overflow.
            while !pending.isEmpty,p.canSendWriteWithoutResponse {
                let n=min(p.maximumWriteValueLength(for:.withoutResponse),pending.count)
                guard n>0 else{fail("无效 BLE 写入长度");return}
                let bytes=Data(pending.prefix(n))
                pending=Data(pending.dropFirst(n))
                p.writeValue(bytes,for:fast,type:.withoutResponse)
            }
            return
        }
        let n=min(p.maximumWriteValueLength(for:.withResponse),pending.count)
        guard n>0 else { return }
        let bytes=Data(pending.prefix(n))
        pending=Data(pending.dropFirst(n))
        writing=true
        p.writeValue(bytes,for:w,type:.withResponse)
    }
    func peripheralIsReady(toSendWriteWithoutResponse p:CBPeripheral) {
        guard p==peripheral else{return};flush()
    }
    func peripheral(_ p:CBPeripheral,didWriteValueFor c:CBCharacteristic,error:Error?) {
        guard p==peripheral else { return }
        writing=false
        if let e=error { fail("蓝牙写入: \(e.localizedDescription)") }
        else { flush();tick() }
    }
    func peripheral(_ p:CBPeripheral,didUpdateValueFor c:CBCharacteristic,error:Error?) {
        guard p==peripheral else { return }
        guard error==nil,let d=c.value else {
            fail("蓝牙通知: \(error?.localizedDescription ?? "没有数据")");return
        }
        do {
            for rec in try framer.append(d) {
                if rec.first==0 {
                    try control(decodeControl(rec))
                    continue
                }
                if stage=="await-user",let temporary=candidateSecret {
                    let packet=try unseal(rec,temporary,"mac-to-ipad")
                    guard packet.kind=="paired",packet.seq==0 else {
                        throw NSError(domain:"Unverified pairing approval",code:1)
                    }
                    let entry=TrustedPeer(id:clientID,secret:hexOf(temporary))
                    let storage = saveTrustedMac(entry)
                    trust=entry;key=temporary
                    log("[BLE] 配对成功；\(storage)")
                    // Continue the authenticated session even if persistence failed.
                    beginHello()
                    continue
                }
                guard let k=key else { throw NSError(domain:"No established session key",code:1) }
                try accept(unseal(rec,k,"mac-to-ipad"))
            }
            tick()
        } catch {
            fail("认证或数据错误: \(error)")
        }
    }
    func accept(_ p:Packet) throws {
        if stage=="await-hello",session.isEmpty,p.kind=="hello",p.seq==0 {
            let parts=p.session.split(separator:":").map(String.init)
            guard parts.count==2,parts[0]==challenge,validID(parts[1]) else {
                throw NSError(domain:"Handshake challenge mismatch",code:1)
            }
            session=p.session
            stage="active"
            retries=0
            last=monotonic()
            log("[BLE] 蓝牙已认证且加密！"+(fastWriter != nil ? "低延迟快速写入已启用" : "兼容确认写入模式"))
            return
        }
        guard stage=="active",p.session==session,p.seq==incoming+1 else {
            throw NSError(domain:"Session sequence mismatch",code:1)
        }
        incoming=p.seq;last=monotonic()
        if p.kind=="reset",p.channel==channel { waitingReset=false;log("[BLE] Mac 已确认 VM 通道");reply(Data("READY".utf8));return }
        guard p.kind=="data" else { return }
        guard p.channel==channel,!waitingReset else { return }
        for line in p.lines { reply(Data(line.utf8)) }
    }
    func send(_ kind:String,_ lines:[String]=[]) {
        outgoing+=1
        emit(Packet(kind:kind,session:session,seq:outgoing,lines:lines,channel:channel))
    }
    func startListener(){
        do {
            let l=try NWListener(using:tcpParams(),on:18766);listener=l
            l.stateUpdateHandler={[weak self] state in
                switch state {
                case .ready:self?.log("[TCP] 端口 18766 就绪，等待 VM 加密连接")
                case .failed(let e):self?.log("[TCP] 监听失败：\(e)")
                default:break
                }
            }
            l.newConnectionHandler={[weak self] c in self?.acceptVM(c)}
            l.start(queue:.main)
        } catch { log("[TCP] 无法监听：\(error)") }
    }
    func armPairing(){
        guard vmKey==nil else{log("[TCP] 已授权 VM；如需更换，请先解除授权");return}
        guard vm==nil else{log("[TCP] 当前有连接，请稍后重试");return}
        pairUntil=monotonic()+90
        log("[TCP] 首次配对已开启（90 秒），请启动 VM 新代理")
    }
    func revokeVM()throws{
        pairUntil=0;vm?.close();try removeVMTrust();vmKey=nil;pairChanged?()
        log("[TCP] VM 授权已解除")
    }
    func acceptVM(_ c:NWConnection){
        guard !stopped,vm==nil,stage=="active" else { c.cancel();return }
        let w=Wire(c);vm=w;vmChallenge=randomBytes(16);vmIn=0;vmOut=0;vmAuthenticated=false;vmLast=monotonic();pairStage=0;pairMine=nil;pairCandidate=nil;pairDigest.removeAll()
        w.onReady={[weak self,weak w] in if let s=self { w?.send(s.vmChallenge) }}
        w.onClose={[weak self,weak w] in
            guard let s=self,s.vm===w else{return}
            s.vm=nil;s.vmAuthenticated=false;s.pairStage=0;s.pairMine=nil;s.pairCandidate=nil;s.pairDigest.removeAll()
            if !s.channel.isEmpty,s.stage=="active" { s.send("close") }
            s.channel="";s.waitingReset=false
            s.log("[TCP] VM 已断开，实体端释放控制")
        }
        w.onFrame={[weak self,weak w] d in
            guard let s=self,let w=w,s.vm===w,s.stage=="active" else{w?.close();return}
            do {
                if s.pairStage != 0 || (s.vmKey==nil && !s.vmAuthenticated) {
                    try s.handleVMPair(d,w);return
                }
                guard let key=s.vmKey else{w.close();return}
                let plain=try decrypt(d,key,s.vmChallenge,1,s.vmIn);s.vmIn+=1;s.vmLast=monotonic()
                if !s.vmAuthenticated {
                    guard plain==Data("KB-SOCKET5".utf8) else{w.close();return}
                    s.vmAuthenticated=true;s.channel=hex(randomBytes(16));s.waitingReset=true
                    s.log("[TCP] VM 加密认证成功；建立蓝牙通道")
                    s.send("reset");return
                }
                guard !s.waitingReset,plain.count<=4096,let line=String(data:plain,encoding:.utf8),!line.contains("\n"),s.pending.count<16000 else{w.close();return}
                s.send("data",[line])
            } catch { w.close();s.log("[TCP] 认证或数据错误") }
        }
        w.start()
    }
    func handleVMPair(_ d:Data,_ w:Wire)throws{
        vmLast=monotonic()
        if pairStage==0 {
            guard vmKey==nil,monotonic()<pairUntil,d.count==33,d.first==0x50 else{w.close();return}
            pairUntil=0 // one attempt per explicit user action
            pairDigest=Data(d.dropFirst())
            let mine=P256.KeyAgreement.PrivateKey();pairMine=mine;pairStage=1
            w.send(mine.publicKey.x963Representation);return
        }
        if pairStage==1 {
            guard d.count==97,pairCommit(d)==pairDigest,let mine=pairMine else{w.close();return}
            let k=try pairKey(mine,Data(d.prefix(65)),vmChallenge,d,mine.publicKey.x963Representation)
            pairCandidate=k;pairStage=2
            guard let approve=pairApproval else{w.close();return}
            approve(pairCode(k)){[weak self,weak w] allowed in
                guard let s=self,let w=w,s.vm===w,s.pairStage==2,let k=s.pairCandidate else{return}
                guard allowed else{w.close();return}
                do{
                    // Persist only after the user compares the two codes.
                    try saveVMTrust(keyData(k));s.vmKey=k;s.pairStage=3;s.vmLast=monotonic()
                    w.send(try encrypt(Data("APPROVED".utf8),k,s.vmChallenge,2,0))
                    s.pairChanged?()
                    s.log("[TCP] VM 授权已保存，等待 VM 确认")
                }catch{s.log("[TCP] 授权保存失败");w.close()}
            };return
        }
        if pairStage==3,let k=pairCandidate {
            guard try decrypt(d,k,vmChallenge,1,0)==Data("SAVED".utf8) else{w.close();return}
            log("[TCP] 双端配对完成，以后自动认证")
            w.send(try encrypt(Data("DONE".utf8),k,vmChallenge,2,1))
            pairStage=4;return
        }
        w.close()
    }
    func reply(_ d:Data){
        guard let w=vm,vmAuthenticated,let key=vmKey else{return}
        do { w.send(try encrypt(d,key,vmChallenge,2,vmOut));vmOut+=1 }
        catch { w.close() }
    }
    func tick() {
        if let w=vm,monotonic()-vmLast>(pairStage==2 ? 90 : (pairStage != 0 ? 15 : 4)) { w.close() }
        guard !stopped,peripheral != nil else { return }
        if stage != "active" {
            let timeout:TimeInterval = (stage=="await-user" || stage=="pairing") ? 120 : 25
            if monotonic()-started>timeout { fail("握手超时，请检查实体 Mac 弹窗及蓝牙权限") }
            return
        }
        if monotonic()-last>15 { fail("加密响应超时");return }
        if monotonic()-lastSend>2 { send("data") }
    }
}
