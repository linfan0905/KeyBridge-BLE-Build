import Foundation

// Only refresh following a real authenticated remote->local transition.
// An immediate new remote session cancels the pending refresh.
struct IdleBLERefresh {
    private(set) var used=false
    private(set) var offAt:Double?
    private(set) var lastRefresh:Double = -10000
    mutating func observe(_ active:Bool,_ now:Double) {
        if active{used=true;offAt=nil}
        else if used,offAt==nil{offAt=now}
    }
    mutating func transportDown(){used=false;offAt=nil}
    mutating func take(_ now:Double,_ ready:Bool)->Bool {
        guard ready,used,let off=offAt,now-off>=0.65,now-lastRefresh>=15 else{return false}
        used=false;offAt=nil;lastRefresh=now;return true
    }
}
