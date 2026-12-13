#pragma once
#include <stdint.h>
#include <string.h>

// Private IPv4/UDP challenge, never submitted to NEPacketTunnelFlow.
// The worker routes only 192.0.2.1:<port> on packet-in to a loopback echo.
enum { RSProbeBytes = 44, RSProbeSource = 49152 };
static inline void Put16(uint8_t *p, uint16_t value) {
    p[0] = value >> 8;
    p[1] = value & 255;
}
static inline uint16_t Get16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}
static inline void MakeProbe(uint8_t *ip, uint16_t port, const uint8_t nonce[16]) {
    memset(ip,0,RSProbeBytes);
    ip[0] = 0x45;
    Put16(ip+2,RSProbeBytes);
    ip[8] = 64;
    ip[9] = 17;
    const uint8_t addresses[] = {198,18,0,1,192,0,2,1};
    memcpy(ip+12,addresses,sizeof addresses);
    uint32_t sum = 0;
    for (int i=0; i<20; i+=2) sum += Get16(ip+i);
    while (sum>>16) sum = (sum&65535)+(sum>>16);
    Put16(ip+10,(uint16_t)~sum);
    Put16(ip+20,RSProbeSource);
    Put16(ip+22,port);
    Put16(ip+24,24);
    // A zero UDP checksum is permitted on IPv4.
    memcpy(ip+28,nonce,16);
}
enum RSProbeResult { NotProbe, OldProbe, CurrentProbe };
static inline enum RSProbeResult CheckProbe(const uint8_t *ip, size_t length, uint16_t port, const uint8_t *nonce) {
    if (length < RSProbeBytes || ip[0] != 0x45 || ip[9] != 17 ||
        Get16(ip+2) != RSProbeBytes || Get16(ip+20) != port ||
        Get16(ip+22) != RSProbeSource || Get16(ip+24) != 24) return NotProbe;
    const uint8_t client[] = {198,18,0,1}, server[] = {192,0,2,1}, local[] = {127,0,0,1};
    if (memcmp(ip+16,client,4) || (memcmp(ip+12,server,4) && memcmp(ip+12,local,4))) return NotProbe;
    return nonce && !memcmp(ip+28,nonce,16) ? CurrentProbe : OldProbe;
}
