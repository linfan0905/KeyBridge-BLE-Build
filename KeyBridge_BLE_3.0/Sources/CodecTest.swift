import Foundation
import CryptoKit
@main struct CodecTest {
    static func main() throws {
        let k=SymmetricKey(size:.bits256)
        let p=Packet(kind:"data",session:"00000000-0000-4000-8000-000000000001:00000000-0000-4000-8000-000000000002",seq:42,lines:["{\"type\":\"ping\"}","中文"],channel:"00112233445566778899aabbccddeeff")
        let legacy=try seal(p,k,"test"),fast=try seal(p,k,"test",compact:true)
        precondition(fast.count<legacy.count && fast[4]==2)
        for frame in [legacy,fast] {
            var f=Framer(),records=[Data]()
            for byte in frame {records += try f.append(Data([byte]))}
            precondition(records.count==1)
            let q=try unseal(records[0],k,"test")
            precondition(q.kind==p.kind && q.session==p.session && q.seq==p.seq && q.lines==p.lines && q.channel==p.channel)
            var tampered=records[0];tampered[tampered.count-1]^=1
            precondition((try? unseal(tampered,k,"test"))==nil)
            precondition((try? unseal(records[0],k,"other"))==nil)
        }
        var f=Framer()
        let combined=try f.append(legacy+fast)
        precondition(combined.count==2)
        var malformed=compactData(p)!
        malformed.removeLast()
        precondition((try? decodeCompact(malformed))==nil)
        print("Codec tests passed; legacy \(legacy.count) bytes, compact \(fast.count) bytes")
    }
}
