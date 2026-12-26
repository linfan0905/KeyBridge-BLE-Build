#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <fcntl.h>
#import <unistd.h>
#import <time.h>
#import <stdatomic.h>
#import <pthread.h>
#import "CaptureMath.h"

// Only the user's Virtual Mac foreground input view and only pointer movement.
// Preserve Virtual's original methods, buttons, gestures, cursor and mode switching.
typedef id (*PointerInit)(id,SEL,CGPoint,NSInteger);
typedef void (*HoverHandler)(id,SEL,UIHoverGestureRecognizer *);
static PointerInit original=NULL;
static HoverHandler originalHover=NULL;
static _Atomic int fd=-1;
static _Atomic uint32_t seq=0;
static double checked=-1;
static BOOL activeCached=NO,fastCached=NO;
static KBCalibration calibration={0};
static BOOL candidateValid=NO,candidateSent=NO,lastSentValid=NO;
static KBPoint candidate,lastSent;
static NSInteger lastButtons=0;
static const char *activeFile="/var/mobile/Library/Application Support/KeyBridgeNative/active";
static const char *fastFile="/var/mobile/Library/Application Support/KeyBridgeNative/fast-v13";

static uint64_t nsNow(void){
    struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);
    return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;
}
static BOOL activeState(BOOL *fast){
    if(!pthread_main_np()){
        BOOL on=access(activeFile,F_OK)==0;*fast=on&&access(fastFile,F_OK)==0;return on;
    }
    double now=nsNow()/1e9;
    if(now-checked>0.1){
        checked=now;BOOL on=access(activeFile,F_OK)==0;
        BOOL f=on&&access(fastFile,F_OK)==0;
        if(on!=activeCached||f!=fastCached){calibration=(KBCalibration){0};lastSentValid=NO;}
        activeCached=on;fastCached=f;
    }
    *fast=fastCached;return activeCached;
}
static int socketFD(void){
    int s=atomic_load(&fd);if(s>=0)return s;
    s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(s<0)return -1;
    if(fcntl(s,F_SETFL,O_NONBLOCK)!=0){close(s);return -1;}
    int expect=-1;if(!atomic_compare_exchange_strong(&fd,&expect,s)){close(s);return expect;}
    return s;
}
static BOOL emit(KBPoint p,uint64_t time,BOOL fast,uint32_t source){
    int s=socketFD();if(s<0)return NO;
    struct sockaddr_in a={0};a.sin_len=sizeof(a);a.sin_family=AF_INET;
    a.sin_port=htons(18878);a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    uint8_t d[28];size_t n=kb_packet(d,p,time,atomic_fetch_add(&seq,1)+1,source,fast);
    BOOL ok=sendto(s,d,n,MSG_DONTWAIT,(struct sockaddr*)&a,sizeof(a))==(ssize_t)n;
    if(ok&&pthread_main_np()){lastSent=p;lastSentValid=YES;}
    return ok;
}
static id observe(id obj,SEL selector,CGPoint p,NSInteger buttons){
    uint64_t captured=nsNow();
    id result=original(obj,selector,p,buttons);
    BOOL main=pthread_main_np(),fast=NO;
    if(main)lastButtons=buttons;
    if(!result||buttons!=0||!isfinite(p.x)||!isfinite(p.y)||p.x<0||p.x>1||p.y<0||p.y>1||!activeState(&fast))return result;
    KBPoint actual;
    if(!kb_normalize(p.x,p.y,0,0,1,1,&actual))return result;
    if(main&&candidateValid&&fast){
        BOOL matches=kb_verify(&calibration,candidate,actual);
        if(candidateSent&&matches)return result;
    }
    (void)emit(actual,captured,fast,0);
    return result;
}
static void earlyHover(id obj,SEL sel,UIHoverGestureRecognizer *recognizer){
    BOOL fast=NO;
    candidateValid=NO;candidateSent=NO;
    // On-screen absolute mapping only. External displays and unsupported view
    // geometry retain the original constructor hook. No relative-delta guessing.
    if(pthread_main_np()&&activeState(&fast)&&fast&&lastButtons==0&&
       [obj isKindOfClass:[UIView class]]&&recognizer.view==obj&&
       ((UIView *)obj).window&&[UIScreen screens].count==1&&
       [UIApplication sharedApplication].applicationState==UIApplicationStateActive&&
       (recognizer.state==UIGestureRecognizerStateBegan||recognizer.state==UIGestureRecognizerStateChanged)){
        UIView *view=obj;CGRect b=view.bounds;CGPoint p=[recognizer locationInView:view];
        candidateValid=kb_normalize(p.x,p.y,b.origin.x,b.origin.y,b.size.width,b.size.height,&candidate);
        if(candidateValid&&kb_ready(&calibration)&&(!lastSentValid||!kb_same(candidate,lastSent)))
            candidateSent=emit(candidate,nsNow(),YES,1);
    }
    originalHover(obj,sel,recognizer);
    candidateValid=NO;candidateSent=NO;
}
static BOOL methodMatchesHover(Method m){
    if(!m||method_getNumberOfArguments(m)!=3)return NO;
    char *r=method_copyReturnType(m),*a=method_copyArgumentType(m,2);
    BOOL ok=r&&r[0]=='v'&&a&&a[0]=='@';
    free(r);free(a);return ok;
}
static void findAndHook(unsigned tries){
    if(tries>120)return;
    if(!original){
        Class cls=NSClassFromString(@"_VZScreenCoordinatePointerEvent");
        Method m=cls?class_getInstanceMethod(cls,NSSelectorFromString(@"initWithLocation:pressedButtons:")):NULL;
        if(m&&method_getNumberOfArguments(m)==4){
            char *r=method_copyReturnType(m),*p=method_copyArgumentType(m,2),*b=method_copyArgumentType(m,3);
            BOOL ok=r&&r[0]=='@'&&p&&strstr(p,"CGPoint=dd")&&b&&(b[0]=='q'||b[0]=='Q');
            free(r);free(p);free(b);
            if(ok){original=(PointerInit)method_getImplementation(m);method_setImplementation(m,(IMP)observe);}
        }
    }
    if(original&&!originalHover){
        Class cls=NSClassFromString(@"VZInputView");SEL sel=NSSelectorFromString(@"handleHover:");
        Method m=cls?class_getInstanceMethod(cls,sel):NULL;
        if(methodMatchesHover(m)){
            originalHover=(HoverHandler)method_getImplementation(m);
            // Add an override to this class if the method is inherited, not a global swizzle.
            if(!class_addMethod(cls,sel,(IMP)earlyHover,method_getTypeEncoding(m)))method_setImplementation(m,(IMP)earlyHover);
            NSLog(@"[KeyBridgeNative] Early absolute hover path available; validates against Virtual coordinates before use");
            return;
        }
    }
    if(tries==120){NSLog(@"[KeyBridgeNative] Early hover unavailable; original pointer path retained");return;}
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.5*NSEC_PER_SEC)),dispatch_get_main_queue(),^{findAndHook(tries+1);});
}
__attribute__((constructor)) static void loadHook(void){
    @autoreleasepool {
        if(![[NSBundle mainBundle].bundleIdentifier isEqualToString:@"com.mac.virtual"])return;
        dispatch_async(dispatch_get_main_queue(),^{findAndHook(0);});
    }
}
