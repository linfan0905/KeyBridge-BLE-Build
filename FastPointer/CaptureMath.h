#ifndef KB_CAPTURE_MATH_H
#define KB_CAPTURE_MATH_H
#include <stdint.h>
#include <stdbool.h>
#include <math.h>
#include <string.h>
#include <arpa/inet.h>

typedef struct {uint32_t x,y;} KBPoint;
typedef struct {unsigned verified;bool disabled;} KBCalibration;
static inline bool kb_normalize(double x,double y,double bx,double by,double w,double h,KBPoint *p){
    if(!isfinite(x)||!isfinite(y)||!isfinite(bx)||!isfinite(by)||!isfinite(w)||!isfinite(h)||w<=0||h<=0)return false;
    double nx=fmax(0.0,fmin(1.0,(x-bx)/w)),ny=fmax(0.0,fmin(1.0,(y-by)/h));
    p->x=(uint32_t)llround(nx*1000000.0);p->y=(uint32_t)llround(ny*1000000.0);return true;
}
static inline bool kb_same(KBPoint a,KBPoint b){return a.x==b.x&&a.y==b.y;}
static inline bool kb_matches(KBPoint a,KBPoint b){
    int64_t dx=(int64_t)a.x-b.x,dy=(int64_t)a.y-b.y;
    return dx>=-2&&dx<=2&&dy>=-2&&dy<=2;
}
static inline bool kb_ready(KBCalibration *c){return !c->disabled&&c->verified>=8;}
static inline bool kb_verify(KBCalibration *c,KBPoint candidate,KBPoint actual){
    if(!kb_matches(candidate,actual)){c->disabled=true;return false;}
    if(c->verified<8)c->verified++;
    return true;
}
static inline void kb_put32(uint8_t *b,uint32_t n){n=htonl(n);memcpy(b,&n,4);}
static inline void kb_put64(uint8_t *b,uint64_t n){kb_put32(b,(uint32_t)(n>>32));kb_put32(b+4,(uint32_t)n);}
static inline size_t kb_packet(uint8_t b[28],KBPoint p,uint64_t ns,uint32_t sequence,uint32_t source,bool fast){
    memcpy(b,fast?"KBP2":"KBP1",4);kb_put32(b+4,p.x);kb_put32(b+8,p.y);
    if(!fast)return 12;
    kb_put64(b+12,ns);kb_put32(b+20,sequence);kb_put32(b+24,source);return 28;
}
#endif
