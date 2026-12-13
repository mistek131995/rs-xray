#include <assert.h>
#include "Probe.h"

int main(void) {
    const uint8_t nonce[16] = {1,2,3,4}, stale[16] = {5,6,7,8};
    uint8_t packet[RSProbeBytes];
    const uint16_t port = 45678;
    MakeProbe(packet,port,nonce);
    unsigned sum = 0;
    for (int i=0;i<20;i+=2) sum += Get16(packet+i);
    while (sum>>16) sum = (sum&65535)+(sum>>16);
    assert(sum == 65535);
    assert(Get16(packet+22)==port && Get16(packet+20)==RSProbeSource);
    assert(CheckProbe(packet,sizeof packet,port,nonce) == NotProbe);
    // Simulate the UDP reply with addresses and ports reversed.
    uint8_t src[4];
    memcpy(src,packet+12,4);
    memcpy(packet+12,packet+16,4);
    memcpy(packet+16,src,4);
    Put16(packet+20,port);
    Put16(packet+22,RSProbeSource);
    assert(CheckProbe(packet,sizeof packet,port,nonce) == CurrentProbe);
    assert(CheckProbe(packet,sizeof packet,port,stale) == OldProbe);
    assert(CheckProbe(packet,sizeof packet,port,NULL) == OldProbe);
    assert(CheckProbe(packet,sizeof packet,port-1,nonce) == NotProbe);
    for (size_t len=0;len<sizeof packet;len++)
        assert(CheckProbe(packet,len,port,nonce) == NotProbe);
    packet[9] = 6;
    assert(CheckProbe(packet,sizeof packet,port,nonce) == NotProbe);
    return 0;
}
