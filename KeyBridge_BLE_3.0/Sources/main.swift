import Foundation
import CoreBluetooth
import CryptoKit
import AppKit
import Darwin

// A peer becomes trusted only after the Mac user approves the matching
// six-digit comparison code. No BLE OS bonding or password entry is required.
final class MacRelay: NSObject, CBPeripheralManagerDelegate {
    var manager: CBPeripheralManager!
    var tx: CBMutableCharacteristic!
    var peer: CBCentral?
    var fastPeer=false
    var framer = Framer(), pending = Data()
    var key: SymmetricKey?
    var trust: TrustedPeer?
    var candidate: SymmetricKey?, candidateID = ""
    var prompt: NSAlert?
    var stage = "idle", channel = "", session = ""
    var incoming: UInt64 = 0, outgoing: UInt64 = 0
    var socket: URLSessionWebSocketTask?, socketGeneration = 0
    var requests: [String] = [], types: [String] = [], sending = false
    var timer: Timer?, last = monotonic(), lastChannelData = monotonic()

    let trustPath = NSHomeDirectory() + "/.keybridge-ble-pair.json"
    override init() {
        super.init()
        if let d = try? Data(contentsOf: URL(fileURLWithPath:trustPath)),
           let stored = try? JSONDecoder().decode(TrustedPeer.self, from:d),
           validID(stored.id), keyFrom(stored.secret) != nil {
            trust = stored
            print("[BLE] Trusted iPad loaded; reconnects need no approval.")
        } else {
            print("[BLE] First connection requires approval on this Mac.")
        }
        manager = CBPeripheralManager(delegate:self, queue:.main)
        timer = Timer.scheduledTimer(withTimeInterval:0.5,repeats:true) { [weak self] _ in
            guard let s = self else { return }
            if !s.session.isEmpty && monotonic() - s.last > 12 {
                s.fail("authenticated heartbeat expired");return
            }
            if s.stage=="active",s.pending.isEmpty {
                if s.socket != nil,monotonic()-s.lastChannelData>4 {
                    s.closeSocket()
                    print("[BLE] VM input heartbeat expired; local control released")
                }
                // Authenticated BLE notifications can wake an iOS central in background.
                s.outgoing+=1
                s.emit(Packet(kind:"keepalive",session:s.session,seq:s.outgoing,channel:s.channel))
            }
        }
    }
    func persist(_ entry:TrustedPeer) throws {
        let d = try JSONEncoder().encode(entry)
        try d.write(to:URL(fileURLWithPath:trustPath),options:.atomic)
        try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:trustPath)
    }
    func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        if peripheral.state != .poweredOn {
            reset()
            print("[BLE] Bluetooth state \(peripheral.state.rawValue)")
            return
        }
        peripheral.removeAllServices()
        // Important: .writeEncryptionRequired and .notifyEncryptionRequired
        // caused macOS 12 BLE pairing failure 4815 with iPadOS 14.
        // ECDH + verified AES-GCM is implemented at application level.
        let rx = CBMutableCharacteristic(type:writeID,properties:[.write],
                                         value:nil,permissions:[.writeable])
        tx = CBMutableCharacteristic(type:notifyID,properties:[.notify],
                                     value:nil,permissions:[])
        let service = CBMutableService(type:serviceID,primary:true)
        let fast = CBMutableCharacteristic(type:fastWriteID,properties:[.writeWithoutResponse],value:nil,permissions:[.writeable])
        service.characteristics = [rx,tx,fast]
        peripheral.add(service)
    }
    func peripheralManager(_ peripheral:CBPeripheralManager,didAdd service:CBService,error:Error?) {
        if let e=error { print("[BLE] Add service failed: \(e)"); return }
        advertise()
    }
    func advertise() {
        guard manager.state == .poweredOn, peer == nil else { return }
        manager.startAdvertising([
            CBAdvertisementDataServiceUUIDsKey:[serviceID],
            CBAdvertisementDataLocalNameKey:"KeyBridge BLE"
        ])
        print("[BLE] Advertising service; awaiting iPad")
    }
    func peripheralManager(_ peripheral:CBPeripheralManager,central:CBCentral,
                           didSubscribeTo characteristic:CBCharacteristic) {
        guard characteristic.uuid == notifyID,
              peer == nil || peer?.identifier == central.identifier else { return }
        reset()
        peer = central
        peripheral.stopAdvertising()
        last = monotonic()
        print("[BLE] iPad subscribed; application-level handshake started")
    }
    func peripheralManager(_ peripheral:CBPeripheralManager,central:CBCentral,
                           didUnsubscribeFrom characteristic:CBCharacteristic) {
        guard peer?.identifier == central.identifier else { return }
        print("[BLE] iPad unsubscribed")
        reset()
        advertise()
    }
    func reset() {
        closeSocket()
        prompt?.window.orderOut(nil)
        prompt?.window.close()
        prompt=nil
        peer=nil; key=nil; candidate=nil; candidateID=""; stage="idle"
        channel=""; session=""; incoming=0; outgoing=0
        framer=Framer(); pending.removeAll();fastPeer=false
    }
    func closeSocket() {
        socketGeneration += 1
        socket?.cancel(with:.goingAway,reason:nil)
        socket=nil
        requests.removeAll(); types.removeAll(); sending=false
    }
    func fail(_ reason:String) {
        print("[BLE] Connection reset: \(reason)")
        reset()
        advertise()
    }
    func queue(_ bytes:Data) throws {
        pending.append(bytes)
        guard pending.count <= 131072 else { throw NSError(domain:"BLE output queue full",code:1) }
        flush()
    }
    func sendControl(_ control:Control) {
        do { try queue(encodeControl(control)) }
        catch { fail("control encode: \(error)") }
    }
    func emit(_ packet:Packet) {
        guard let k=key else { fail("no session key"); return }
        do { try queue(seal(packet,k,"mac-to-ipad",compact:fastPeer)) }
        catch { fail("secure encode: \(error)") }
    }
    func flush() {
        guard let c=peer, let ch=tx else { return }
        while !pending.isEmpty {
            let n=min(c.maximumUpdateValueLength,pending.count)
            guard n>0 else { return }
            let part=Data(pending.prefix(n))
            if !manager.updateValue(part,for:ch,onSubscribedCentrals:[c]) { return }
            pending=Data(pending.dropFirst(n))
        }
    }
    func peripheralManagerIsReady(toUpdateSubscribers peripheral:CBPeripheralManager) { flush() }
    func peripheralManager(_ peripheral:CBPeripheralManager,didReceiveWrite writes:[CBATTRequest]) {
        // Write commands have no ATT response; respond once to reliable batches.
        let reliable=writes.first(where:{$0.characteristic.uuid==writeID})
        for req in writes {
            let fast=req.characteristic.uuid==fastWriteID
            guard (req.characteristic.uuid==writeID || fast),
                  peer?.identifier==req.central.identifier,let bytes=req.value,
                  !fast || stage=="active" else {
                if let reliable=reliable {peripheral.respond(to:reliable,withResult:.writeNotPermitted)}
                return
            }
            do {
                if fast && !fastPeer {fastPeer=true;print("[BLE] Low-latency write commands enabled")}
                for rec in try framer.append(bytes) {
                    if rec.first==0 {try control(decodeControl(rec))}
                    else {
                        guard let k=key else{throw NSError(domain:"Unexpected encrypted data",code:1)}
                        try accept(unseal(rec,k,"ipad-to-mac"))
                    }
                }
            } catch {
                if let reliable=reliable {peripheral.respond(to:reliable,withResult:.unlikelyError)}
                fail("frame/handshake error: \(error)")
                return
            }
        }
        if let reliable=reliable {peripheral.respond(to:reliable,withResult:.success)}
    }
    func control(_ c:Control) throws {
        guard session.isEmpty else { throw NSError(domain:"Control after session",code:1) }
        if c.kind == "resume" {
            guard validID(c.id),validID(c.nonce) else {
                throw NSError(domain:"Invalid resume identifiers",code:1)
            }
            guard let t=trust,t.id==c.id,let paired=keyFrom(t.secret) else {
                print("[BLE] Unknown iPad requested auto reconnect; new approval required.")
                sendControl(Control(kind:"pair-required"))
                return
            }
            let nonce=sessionID()
            key=makeSessionKey(paired,ipadNonce:c.nonce,macNonce:nonce)
            stage="await-hello"
            last=monotonic()
            sendControl(Control(kind:"resume-ok",nonce:nonce))
            print("[BLE] Known iPad; waiting for encrypted session proof")
            return
        }
        if c.kind == "pair" {
            guard validID(c.id),c.pub.utf8.count<=200,
                  let raw=Data(base64Encoded:c.pub),raw.count==65 else {
                throw NSError(domain:"Invalid pairing request",code:1)
            }
            guard stage == "idle" else { throw NSError(domain:"Pairing already active",code:1) }
            let other=try P256.KeyAgreement.PublicKey(x963Representation:raw)
            let mine=P256.KeyAgreement.PrivateKey()
            let shared=try mine.sharedSecretFromKeyAgreement(with:other)
            let secret=makePairSecret(shared)
            candidate=secret
            candidateID=c.id
            stage="waiting-user"
            let pub=mine.publicKey.x963Representation.base64EncodedString()
            sendControl(Control(kind:"pair-challenge",pub:pub))
            showPairingApproval(pairCode:pairingCode(secret),id:c.id)
            print("[BLE] First pairing candidate; approve only if the six-digit codes match.")
            return
        }
        throw NSError(domain:"Unexpected control kind: \(c.kind)",code:1)
    }
    func showPairingApproval(pairCode:String,id:String) {
        let dialog=NSAlert()
        dialog.messageText="允许 iPad 控制这台 Mac？"
        dialog.informativeText="请确认 iPad 的 KeyBridge App 显示同一个六位配对码：\(pairCode)\n只有号码一致时才点击「允许」。"
        dialog.alertStyle = .warning
        dialog.addButton(withTitle:"允许")
        dialog.addButton(withTitle:"拒绝")
        dialog.buttons[0].target=self
        dialog.buttons[0].action=#selector(allowPairing(_:))
        dialog.buttons[1].target=self
        dialog.buttons[1].action=#selector(rejectPairing(_:))
        prompt=dialog
        // Display modelessly: runModal() would block BLE's fragmented
        // GATT handshake while the user is looking at the comparison code.
        let window=dialog.window
        window.level = .floating
        window.makeKeyAndOrderFront(nil)
        NSApplication.shared.activate(ignoringOtherApps:true)
    }
    @objc func allowPairing(_ sender:NSButton) { finishPairing(approved:true) }
    @objc func rejectPairing(_ sender:NSButton) { finishPairing(approved:false) }
    func finishPairing(approved:Bool) {
        guard stage=="waiting-user",let secret=candidate,
              !candidateID.isEmpty else { return }
        let id=candidateID
        stage="authorizing"
        prompt?.window.orderOut(nil)
        prompt?.window.close()
        prompt=nil
        if !approved {
            print("[BLE] User declined pairing")
            sendControl(Control(kind:"pair-denied"))
            candidate=nil;candidateID="";stage="denied"
            return
        }
        let entry=TrustedPeer(id:id,secret:hexOf(secret))
        do { try persist(entry) }
        catch {
            print("[BLE] Cannot save trusted pair: \(error)")
            sendControl(Control(kind:"pair-denied"))
            candidate=nil;candidateID="";stage="denied"
            return
        }
        trust=entry;key=secret
        stage="await-hello";last=monotonic()
        emit(Packet(kind:"paired",session:"",seq:0))
        candidate=nil;candidateID=""
        print("[BLE] iPad approved; trust saved for automatic reconnect")
    }
    func accept(_ p:Packet) throws {
        if p.kind=="hello",p.seq==0,validID(p.session),session.isEmpty,
           stage=="await-hello" {
            session=p.session + ":" + sessionID()
            incoming=0;outgoing=0;last=monotonic();stage="active"
            emit(Packet(kind:"hello",session:session,seq:0))
            print("[BLE] Authenticated and encrypted session established")
            return
        }
        guard stage=="active",!session.isEmpty,p.session==session,
              p.seq==incoming+1,
              (p.kind=="data" || p.kind=="reset" || p.kind=="close"),
              p.lines.count<=32 else {
            throw NSError(domain:"Invalid secure session/sequence",code:1)
        }
        incoming=p.seq;last=monotonic()
        if p.kind=="close" {
            guard p.channel==channel else { throw NSError(domain:"close channel",code:1) }
            closeSocket();channel="";return
        }
        if p.kind=="reset" {
            guard p.channel.count==32,p.channel.allSatisfy({$0.isHexDigit}) else {
                throw NSError(domain:"channel",code:1)
            }
            closeSocket();channel=p.channel;lastChannelData=monotonic();outgoing+=1
            emit(Packet(kind:"reset",session:session,seq:outgoing,channel:channel))
            return
        }
        if p.lines.isEmpty {
            outgoing+=1
            emit(Packet(kind:"keepalive",session:session,seq:outgoing,channel:channel))
            return
        }
        guard !channel.isEmpty,p.channel==channel else {
            throw NSError(domain:"wrong channel",code:2)
        }
        lastChannelData=monotonic()
        for line in p.lines {
            guard line.utf8.count<=4096,
                  let d=line.data(using:.utf8),
                  let obj=try JSONSerialization.jsonObject(with:d) as? [String:Any],
                  let kind=obj["type"] as? String else {
                throw NSError(domain:"Invalid local JSON message",code:1)
            }
            if socket==nil {
                guard kind=="hello" else { continue }
                openSocket()
            }
            requests.append(line)
            if requests.count+types.count>128 { throw NSError(domain:"queue",code:1) }
        }
        pump()
    }
    func openSocket() {
        socketGeneration+=1
        socket=URLSession.shared.webSocketTask(with:URL(string:"ws://127.0.0.1:18765/keys")!)
        socket?.resume()
        read(socketGeneration)
    }
    func pump() {
        guard !sending,let s=socket,!requests.isEmpty else { return }
        let line=requests.removeFirst()
        let obj=(try? JSONSerialization.jsonObject(with:Data(line.utf8))) as? [String:Any]
        types.append(obj?["type"] as? String ?? "")
        sending=true
        let g=socketGeneration
        s.send(.string(line)) { [weak self] error in
            DispatchQueue.main.async {
                guard let self=self,self.socketGeneration==g else { return }
                self.sending=false
                if let e=error { self.fail("local WebSocket send failed: \(e)") }
                else { self.pump() }
            }
        }
    }
    func read(_ g:Int) {
        socket?.receive { [weak self] result in
            DispatchQueue.main.async {
                guard let self=self,self.socketGeneration==g else { return }
                switch result {
                case .failure(let error):
                    self.fail("local WebSocket receive failed: \(error)")
                case .success(let message):
                    let line:String
                    switch message {
                    case .string(let s): line=s
                    case .data(let d): line=String(data:d,encoding:.utf8) ?? ""
                    @unknown default: line=""
                    }
                    guard !self.types.isEmpty else {
                        self.fail("unexpected WebSocket reply")
                        return
                    }
                    let kind=self.types.removeFirst()
                    let obj=(try? JSONSerialization.jsonObject(with:Data(line.utf8))) as? [String:Any]
                    if kind=="hello" || kind=="ping" || obj?["ok"] as? Bool != true {
                        self.outgoing+=1
                        self.emit(Packet(kind:"data",session:self.session,seq:self.outgoing,
                                         lines:[line],channel:self.channel))
                    }
                    if kind=="bye" { self.closeSocket();return }
                    self.read(g)
                }
            }
        }
    }
}
let app = NSApplication.shared
app.setActivationPolicy(.regular)
let relay = MacRelay()
print("KeyBridge BLE Alpha 5.3 Mac. Keep existing KeyBridge 2.5 running. Ctrl-C quits.")
withExtendedLifetime(relay) { app.run() }
