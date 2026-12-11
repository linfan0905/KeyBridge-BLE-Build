import Foundation
import CoreBluetooth
import CryptoKit

// KeyBridge BLE Alpha 2: the BLE ATT characteristics intentionally do not
// request OS-level bonding. The application authenticates every session.
let serviceID = CBUUID(string: "A1EDE030-2100-4C9A-9612-5D0E9F2C0001")
let writeID = CBUUID(string: "A1EDE030-2100-4C9A-9612-5D0E9F2C0002")
let fastWriteID = CBUUID(string: "A1EDE030-2100-4C9A-9612-5D0E9F2C0004")
let notifyID = CBUUID(string: "A1EDE030-2100-4C9A-9612-5D0E9F2C0003")
let maxRecord = 32768

struct Packet: Codable {
    var kind: String
    var session: String
    var seq: UInt64
    var lines: [String] = []
    var channel: String = ""
}
struct Control: Codable {
    var kind: String
    var id: String = ""
    var pub: String = ""
    var nonce: String = ""
}
struct TrustedPeer: Codable {
    var id: String
    var secret: String
}
func keyFrom(_ hex: String) -> SymmetricKey? {
    guard hex.count == 64 else { return nil }
    var d = Data(), i = hex.startIndex
    for _ in 0..<32 {
        let j = hex.index(i, offsetBy: 2)
        guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }
        d.append(b); i = j
    }
    return SymmetricKey(data: d)
}
func hexOf(_ key: SymmetricKey) -> String {
    key.withUnsafeBytes { Data($0).map { String(format:"%02x", $0) }.joined() }
}
func makePairSecret(_ shared: SharedSecret) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(using: SHA256.self,
        salt: Data("KeyBridge-BLE-pair-v2".utf8),
        sharedInfo: Data("P256 first pairing".utf8), outputByteCount: 32)
}
func makeSessionKey(_ paired: SymmetricKey, ipadNonce: String, macNonce: String) -> SymmetricKey {
    HKDF<SHA256>.deriveKey(inputKeyMaterial: paired,
        salt: Data((ipadNonce + ":" + macNonce).utf8),
        info: Data("KeyBridge-BLE-session-v2".utf8), outputByteCount: 32)
}
func pairingCode(_ key: SymmetricKey) -> String {
    let bytes = Array(HMAC<SHA256>.authenticationCode(
        for: Data("KeyBridge-BLE-confirm-code-v2".utf8), using: key))
    let value = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16) |
        (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
    return String(format: "%06u", value % 1000000)
}
struct Framer {
    var buffer = Data()
    mutating func append(_ d: Data) throws -> [Data] {
        buffer.append(d)
        guard buffer.count <= 262144 else { buffer.removeAll(); throw NSError(domain:"BLE buffer overflow",code:1) }
        var out: [Data] = []
        while buffer.count >= 4 {
            let n = buffer.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
            guard n >= 2, n <= maxRecord else { buffer.removeAll(); throw NSError(domain:"Invalid BLE frame",code:1) }
            if buffer.count < 4+n { break }
            out.append(Data(buffer.dropFirst(4).prefix(n)))
            buffer = Data(buffer.dropFirst(4+n))
        }
        return out
    }
}
func makeFrame(_ payload: Data) throws -> Data {
    guard payload.count >= 2, payload.count <= maxRecord else { throw NSError(domain:"BLE record size",code:1) }
    let n = UInt32(payload.count)
    var output = Data([UInt8(n >> 24),UInt8((n >> 16)&255),UInt8((n >> 8)&255),UInt8(n&255)])
    output.append(payload)
    return output
}
func encodeControl(_ c: Control) throws -> Data {
    var d = Data([0])
    d.append(try JSONEncoder().encode(c))
    return try makeFrame(d)
}
func decodeControl(_ d: Data) throws -> Control {
    guard d.first == 0 else { throw NSError(domain:"Unexpected secure frame",code:1) }
    return try JSONDecoder().decode(Control.self,from:Data(d.dropFirst()))
}
// Compact authenticated data frames. Control and legacy frames remain unchanged.
func compactData(_ p:Packet)->Data? {
    guard p.kind=="data",p.lines.count<=32,p.channel.count==32 else{return nil}
    let ids=p.session.split(separator:":")
    guard ids.count==2,let a=UUID(uuidString:String(ids[0])),let b=UUID(uuidString:String(ids[1])),
          let channel=UUID(uuidString:String(p.channel.prefix(8))+"-"+String(p.channel.dropFirst(8).prefix(4))+"-"+String(p.channel.dropFirst(12).prefix(4))+"-"+String(p.channel.dropFirst(16).prefix(4))+"-"+String(p.channel.dropFirst(20))),
          p.session==a.uuidString.lowercased()+":"+b.uuidString.lowercased(),
          p.channel==channel.uuidString.lowercased().replacingOccurrences(of:"-",with:"") else{return nil}
    var n=p.seq.bigEndian
    var d=withUnsafeBytes(of:&n){Data($0)}
    for id in [a,b,channel] {
        var u=id.uuid
        withUnsafeBytes(of:&u){d.append(contentsOf:$0)}
    }
    d.append(UInt8(p.lines.count))
    for line in p.lines {
        let bytes=Data(line.utf8)
        guard bytes.count<=4096 else{return nil}
        d.append(UInt8(bytes.count>>8));d.append(UInt8(bytes.count&255));d.append(bytes)
    }
    return d
}
func decodeCompact(_ d:Data)throws->Packet {
    let bytes=Array(d)
    let error=NSError(domain:"Invalid compact BLE frame",code:1)
    guard bytes.count>=57,bytes[56]<=32 else{throw error}
    func uuid(_ i:Int)->UUID {
        UUID(uuid:(bytes[i],bytes[i+1],bytes[i+2],bytes[i+3],bytes[i+4],bytes[i+5],bytes[i+6],bytes[i+7],bytes[i+8],bytes[i+9],bytes[i+10],bytes[i+11],bytes[i+12],bytes[i+13],bytes[i+14],bytes[i+15]))
    }
    let seq=bytes.prefix(8).reduce(UInt64(0)){($0<<8)|UInt64($1)}
    let session=uuid(8).uuidString.lowercased()+":"+uuid(24).uuidString.lowercased()
    let channel=uuid(40).uuidString.lowercased().replacingOccurrences(of:"-",with:"")
    var i=57,lines=[String]()
    for _ in 0..<Int(bytes[56]) {
        guard i+2<=bytes.count else{throw error}
        let n=Int(bytes[i])*256+Int(bytes[i+1]);i+=2
        guard n<=4096,i+n<=bytes.count,let line=String(bytes:bytes[i..<i+n],encoding:.utf8) else{throw error}
        lines.append(line);i+=n
    }
    guard i==bytes.count else{throw error}
    return Packet(kind:"data",session:session,seq:seq,lines:lines,channel:channel)
}
func seal(_ p: Packet, _ key: SymmetricKey, _ direction: String, compact:Bool=false) throws -> Data {
    let packed=compact ? compactData(p) : nil
    let d:Data
    if let packed=packed {d=packed} else {d=try JSONEncoder().encode(p)}
    let marker:UInt8=packed==nil ? 1 : 2
    let auth=Data((direction+(marker==2 ? "-compact-v1" : "")).utf8)
    let box = try AES.GCM.seal(d, using: key, authenticating:auth)
    guard let combined = box.combined else { throw NSError(domain:"GCM record missing",code:1) }
    var payload = Data([marker]); payload.append(combined)
    return try makeFrame(payload)
}
func unseal(_ d: Data, _ key: SymmetricKey, _ direction: String) throws -> Packet {
    guard let marker=d.first,marker==1 || marker==2 else { throw NSError(domain:"Expected secure frame",code:1) }
    let auth=Data((direction+(marker==2 ? "-compact-v1" : "")).utf8)
    let plain = try AES.GCM.open(AES.GCM.SealedBox(combined:Data(d.dropFirst())),
        using:key, authenticating:auth)
    if marker==2 {return try decodeCompact(plain)}
    return try JSONDecoder().decode(Packet.self,from:plain)
}
func sessionID() -> String { UUID().uuidString.lowercased() }
func validID(_ s: String) -> Bool { UUID(uuidString:s) != nil && s.count == 36 }
func monotonic() -> TimeInterval { ProcessInfo.processInfo.systemUptime }
