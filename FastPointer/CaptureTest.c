#include "CaptureMath.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    KBPoint p={0},a={500000,700000},b={500001,699999},c={700000,700000};
    assert(kb_normalize(500,350,0,0,1000,500,&p)&&kb_same(p,a));
    assert(kb_normalize(1100,-3,0,0,1000,500,&p)&&p.x==1000000&&p.y==0);
    assert(!kb_normalize(1,1,0,0,0,1,&p));
    KBCalibration cal={0};
    for(int i=0;i<8;i++){assert(!kb_ready(&cal));assert(kb_verify(&cal,a,b));}
    assert(kb_ready(&cal));assert(!kb_verify(&cal,a,c));assert(!kb_ready(&cal));
    uint8_t d[28];assert(kb_packet(d,a,0x1020304050607080ULL,0x11223344,1,true)==28);
    assert(!memcmp(d,"KBP2",4)&&d[12]==0x10&&d[19]==0x80&&d[20]==0x11&&d[23]==0x44&&d[27]==1);
    assert(kb_packet(d,a,0,0,0,false)==12&&!memcmp(d,"KBP1",4));
    puts("Absolute normalization, calibration, mismatch fallback and packet versions passed.");
}
