import Foundation
import Network
import CryptoKit
import Security

func randomBytes(_ n:Int)->Data {
    var d=Data(count:n)
    let status=d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault,n,$0.baseAddress!) }
    precondition(status==errSecSuccess)
    return d
}
func hex(_ d:Data)->String { d.map{String(format:"%02x",$0)}.joined() }
func unhex(_ s:String)->Data? {
    guard s.count==32 else{return nil}
    var d=Data();var i=s.startIndex
    for _ in 0..<16 {
        let j=s.index(i,offsetBy:2)
        guard let v=UInt8(s[i..<j],radix:16) else{return nil}
        d.append(v);i=j
    }
    return d
}
func aad(_ challenge:Data,_ direction:UInt8,_ seq:UInt64)->Data {
    var d=challenge;d.append(direction)
    var n=seq.bigEndian
    withUnsafeBytes(of:&n){d.append(contentsOf:$0)}
    return d
}
func encrypt(_ d:Data,_ key:SymmetricKey,_ challenge:Data,_ direction:UInt8,_ seq:UInt64)throws->Data {
    try AES.GCM.seal(d,using:key,authenticating:aad(challenge,direction,seq)).combined!
}
func decrypt(_ d:Data,_ key:SymmetricKey,_ challenge:Data,_ direction:UInt8,_ seq:UInt64)throws->Data {
    try AES.GCM.open(AES.GCM.SealedBox(combined:d),using:key,authenticating:aad(challenge,direction,seq))
}
func tcpParams()->NWParameters {
    let tcp=NWProtocolTCP.Options();tcp.noDelay=true
    return NWParameters(tls:nil,tcp:tcp)
}
final class Wire {
    let c:NWConnection
    var onFrame:((Data)->Void)?
    var onReady:(()->Void)?
    var onClose:(()->Void)?
    var closed=false,queued=0
    init(_ c:NWConnection){self.c=c}
    func start(){
        c.stateUpdateHandler={[weak self] state in
            guard let s=self,!s.closed else{return}
            switch state {
            case .ready:s.onReady?();s.readHeader()
            case .failed(_),.cancelled:s.close()
            default:break
            }
        }
        c.start(queue:.main)
    }
    func close(){
        guard !closed else{return}
        closed=true;c.cancel();onClose?()
    }
    func send(_ d:Data){
        guard !closed,d.count>0,d.count<=8192,queued<64 else{close();return}
        var n=UInt32(d.count).bigEndian
        var frame=withUnsafeBytes(of:&n){Data($0)}
        frame.append(d);queued+=1
        c.send(content:frame,completion:.contentProcessed{[weak self] error in
            guard let s=self else{return};s.queued-=1
            if error != nil{s.close()}
        })
    }
    func readHeader(){
        guard !closed else{return}
        c.receive(minimumIncompleteLength:4,maximumLength:4){[weak self] d,_,done,error in
            guard let s=self,!s.closed else{return}
            guard error==nil,!done,let d=d,d.count==4 else{s.close();return}
            let n=d.reduce(0){($0<<8)|Int($1)}
            guard n>0,n<=8192 else{s.close();return}
            s.c.receive(minimumIncompleteLength:n,maximumLength:n){[weak s] body,_,done,error in
                guard let s=s,!s.closed else{return}
                guard error==nil,!done,let body=body,body.count==n else{s.close();return}
                s.onFrame?(body);s.readHeader()
            }
        }
    }
}


// Persistent single-peer authorization. Private local files, never shared folders.
func vmTrustURL() throws -> URL {
    let fm=FileManager.default
    let base=try fm.url(for:.applicationSupportDirectory,in:.userDomainMask,appropriateFor:nil,create:true)
    let dir=base.appendingPathComponent("KeyBridgeSocket-Private",isDirectory:true)
    try fm.createDirectory(at:dir,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
    try fm.setAttributes([.posixPermissions:0o700],ofItemAtPath:dir.path)
    return dir.appendingPathComponent("vm-pair-v2.key")
}
func loadVMTrust()->Data? {
    guard let u=try? vmTrustURL(),let d=try? Data(contentsOf:u),d.count==32 else{return nil}
    return d
}
func saveVMTrust(_ d:Data)throws {
    guard d.count==32 else{throw NSError(domain:"Invalid trust key",code:1)}
    let u=try vmTrustURL()
    #if os(iOS)
    try d.write(to:u,options:[.atomic,.completeFileProtectionUntilFirstUserAuthentication])
    #else
    try d.write(to:u,options:.atomic)
    #endif
    try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:u.path)
    guard try Data(contentsOf:u)==d else{throw NSError(domain:"Trust verification",code:1)}
}
func removeVMTrust()throws {
    let u=try vmTrustURL()
    if FileManager.default.fileExists(atPath:u.path){try FileManager.default.removeItem(at:u)}
}
func pairCommit(_ reveal:Data)->Data { Data(SHA256.hash(data:reveal)) }
func pairKey(_ mine:P256.KeyAgreement.PrivateKey,_ peer:Data,_ challenge:Data,_ reveal:Data,_ serverPub:Data)throws->SymmetricKey {
    let pub=try P256.KeyAgreement.PublicKey(x963Representation:peer)
    let shared=try mine.sharedSecretFromKeyAgreement(with:pub)
    return shared.hkdfDerivedSymmetricKey(using:SHA256.self,salt:challenge,sharedInfo:Data("KB-SOCKET-PAIR-2".utf8)+reveal+serverPub,outputByteCount:32)
}
func pairCode(_ k:SymmetricKey)->String {
    let d=Array(HMAC<SHA256>.authenticationCode(for:Data("KB-SOCKET-SAS-2".utf8),using:k))
    let n=(UInt32(d[0])<<24)|(UInt32(d[1])<<16)|(UInt32(d[2])<<8)|UInt32(d[3])
    return String(format:"%06u",n%1000000)
}
func keyData(_ k:SymmetricKey)->Data { k.withUnsafeBytes{Data($0)} }
