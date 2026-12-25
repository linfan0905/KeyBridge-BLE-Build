#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <fcntl.h>
#import <math.h>
#import <unistd.h>
#import <string.h>
#import <time.h>

// Hook only the Virtual Mac host pointer constructor, never global keyboard,
// touch data, or system processes. Original behavior is always preserved.
typedef id (*PointerInit)(id,SEL,CGPoint,NSInteger);
static PointerInit original=NULL;
static int fd=-1;
static double checked=-1;static BOOL enabled=NO;
static BOOL active(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);double seconds=t.tv_sec+t.tv_nsec/1e9;if(seconds-checked>0.1){checked=seconds;enabled=access("/var/mobile/Library/Application Support/KeyBridgeNative/active",F_OK)==0;}return enabled;}
static void openSocket(void) {
    if(fd>=0)return;
    int s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(s<0)return;
    struct sockaddr_in a={0};a.sin_len=sizeof(a);a.sin_family=AF_INET;
    a.sin_port=htons(18878);a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    fcntl(s,F_SETFL,O_NONBLOCK);
    if(connect(s,(struct sockaddr*)&a,sizeof(a))!=0){close(s);return;}
    fd=s;
}
static id observe(id obj,SEL selector,CGPoint p,NSInteger buttons) {
    id result=original(obj,selector,p,buttons);
    if(result && buttons==0 && isfinite(p.x) && isfinite(p.y) &&
       p.x>=0 && p.x<=1 && p.y>=0 && p.y<=1 && active()){
        openSocket();
        if(fd>=0){
            uint8_t d[12]={'K','B','P','1'};
            uint32_t x=htonl((uint32_t)llround(p.x*1000000.0)),y=htonl((uint32_t)llround(p.y*1000000.0));
            memcpy(d+4,&x,4);memcpy(d+8,&y,4);
            (void)send(fd,d,sizeof(d),MSG_DONTWAIT);
        }
    }
    return result;
}
static void findAndHook(unsigned tries){
    if(original || tries>120)return;
    Class cls=NSClassFromString(@"_VZScreenCoordinatePointerEvent");
    SEL sel=NSSelectorFromString(@"initWithLocation:pressedButtons:");
    Method m=cls?class_getInstanceMethod(cls,sel):NULL;
    if(m && method_getNumberOfArguments(m)==4){
        char *r=method_copyReturnType(m),*p=method_copyArgumentType(m,2),*b=method_copyArgumentType(m,3);
        BOOL match=r && r[0]=='@' && p && strstr(p,"CGPoint=dd") && b && (b[0]=='q'||b[0]=='Q');
        free(r);free(p);free(b);
        if(match){
            original=(PointerInit)method_getImplementation(m);
            method_setImplementation(m,(IMP)observe);
            NSLog(@"[KeyBridgeNative] Virtual Mac host pointer hook active");
            return;
        }
        NSLog(@"[KeyBridgeNative] pointer ABI mismatch; unchanged");
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.5*NSEC_PER_SEC)),dispatch_get_main_queue(),^{findAndHook(tries+1);});
}
__attribute__((constructor)) static void loadHook(void){
    @autoreleasepool {
        if(![[NSBundle mainBundle].bundleIdentifier isEqualToString:@"com.mac.virtual"])return;
        dispatch_async(dispatch_get_main_queue(),^{findAndHook(0);});
    }
}
