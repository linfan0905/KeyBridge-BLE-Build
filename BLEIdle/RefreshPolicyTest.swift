import Foundation
@main struct RefreshPolicyTest {
    static func main(){
        var p=IdleBLERefresh()
        p.observe(false,1);precondition(!p.take(100,true))
        p.observe(true,101);precondition(!p.take(102,true))
        p.observe(false,103);precondition(!p.take(103.3,true))
        p.observe(true,103.4);precondition(!p.take(104,true))
        p.observe(false,105);precondition(!p.take(106,false))
        precondition(p.take(106,true));precondition(!p.take(110,true))
        p.observe(false,111);precondition(!p.take(130,true))
        p.observe(true,131);p.observe(false,132);p.transportDown();precondition(!p.take(134,true))
        p.observe(true,135);p.observe(false,136);precondition(p.take(137,true))
        p.observe(true,138);p.observe(false,139);precondition(!p.take(140,true))
        p.observe(true,141);precondition(!p.take(160,true))
        p.observe(false,161);precondition(p.take(162,true))
        print("Idle reconnect policy passed: no initial/active reset, quick switch cancels, single refresh, cooldown and down reset.")
    }
}
