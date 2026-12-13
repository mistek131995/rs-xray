#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <arpa/inet.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/uio.h>
#import "hev-main.h"
#import "Probe.h"

static NSError *Failure(NSString *message) {
    return [NSError errorWithDomain:@"com.rsxray.RsXray.PacketTunnel" code:1
        userInfo:@{NSLocalizedDescriptionKey:message}];
}

@interface PacketTunnel : NEPacketTunnelProvider
@end

@implementation PacketTunnel {
    dispatch_queue_t _queue;
    dispatch_source_t _readable, _watch;
    dispatch_group_t _engine;
    int _socket;
    NSData *_token;
    NSTimeInterval _lastHeartbeat;
    NSUInteger _generation;
    BOOL _running; // engine lifetime, including the initial packet test
    uint16_t _probePort;
    NSData *_challenge;
    NSTimeInterval _deadline;
    void (^_startReply)(NSError *);
    void (^_healthReply)(NSData *);
}
- (instancetype)init {
    if ((self = [super init])) {
        _queue = dispatch_queue_create("com.rsxray.packet",DISPATCH_QUEUE_SERIAL);
        _socket = -1;
    }
    return self;
}

// HEV's Darwin adapter uses a 32-bit network-order address family followed by
// the IP packet. A datagram socket pair preserves packet boundaries without
// accessing the private file descriptor of NEPacketTunnelFlow.
- (void)readPackets:(NSUInteger)generation {
    [self.packetFlow readPacketsWithCompletionHandler:^(NSArray<NSData *> *packets, NSArray<NSNumber *> *families) {
        dispatch_async(self->_queue, ^{
            if (!self->_running || generation != self->_generation) return;
            for (NSUInteger i=0; i<packets.count; i++) {
                uint32_t family = htonl(families[i].unsignedIntValue);
                struct iovec vec[] = {{&family,sizeof family},{(void *)packets[i].bytes,packets[i].length}};
                if (writev(self->_socket,vec,2)<0 && errno!=EAGAIN && errno!=ENOBUFS && errno!=EINTR) {
                    [self fail:@"Cannot deliver outbound packet"]; return;
                }
            }
            [self readPackets:generation];
        });
    }];
}
// All transitions, including stop and timeout, are serialized on _queue.
- (void)sendProbe {
    uint8_t packet[4 + RSProbeBytes];
    uint32_t family = htonl(AF_INET);
    memcpy(packet,&family,4);
    MakeProbe(packet+4,_probePort,_challenge.bytes);
    ssize_t written = send(_socket,packet,sizeof packet,MSG_DONTWAIT);
    if (written < 0 && errno != EAGAIN && errno != ENOBUFS && errno != EINTR)
        [self fail:@"Cannot send tunnel health packet"];
}
- (void)beginProbe {
    uuid_t nonce;
    [NSUUID.UUID getUUIDBytes:nonce];
    _challenge = [NSData dataWithBytes:nonce length:sizeof nonce];
    _deadline = NSProcessInfo.processInfo.systemUptime + (_startReply ? 6.0 : 2.0);
    [self sendProbe];
}
- (void)probeSucceeded {
    _challenge = nil;
    _lastHeartbeat = NSProcessInfo.processInfo.systemUptime;
    if (_startReply) {
        void (^complete)(NSError *) = _startReply;
        _startReply = nil;
        [self readPackets:_generation];
        complete(nil);
    } else if (_healthReply) {
        void (^reply)(NSData *) = _healthReply;
        _healthReply = nil;
        reply(_token);
    }
}
- (void)drain {
    uint8_t buf[65540];
    NSMutableArray *packets = [NSMutableArray array], *protocols = [NSMutableArray array];
    for (int i=0; i<64; i++) {
        ssize_t count = recv(_socket,buf,sizeof buf,MSG_DONTWAIT);
        if (count<0 && (errno==EAGAIN || errno==EINTR)) break;
        if (count<=4) { [self fail:@"Invalid tunnel response"]; return; }
        uint32_t family;
        memcpy(&family,buf,4);
        family = ntohl(family);
        if (family != AF_INET && family != AF_INET6) continue;
        if (family == AF_INET) {
            enum RSProbeResult result = CheckProbe(buf+4,(size_t)count-4,_probePort,_challenge.bytes);
            if (result == CurrentProbe) [self probeSucceeded];
            if (result != NotProbe) continue;
        }
        [packets addObject:[NSData dataWithBytes:buf+4 length:(NSUInteger)count-4]];
        [protocols addObject:@(family)];
    }
    if (packets.count && ![self.packetFlow writePackets:packets withProtocols:protocols])
        [self fail:@"Cannot deliver inbound packets"];
}

- (void)startTunnelWithOptions:(NSDictionary *)options completionHandler:(void (^)(NSError *))complete {
    NSString *endpoint = options[@"endpoint"], *secret = options[@"secret"];
    int port = [options[@"port"] intValue];
    int probePort = [options[@"probePort"] intValue];
    struct in_addr ip;
    if (probePort < 1 || probePort > 65535 || port < 1 || port > 65535 || ![endpoint isKindOfClass:NSString.class] ||
        inet_pton(AF_INET,endpoint.UTF8String,&ip)!=1 || ![secret isKindOfClass:NSString.class] ||
        ![[[NSUUID alloc] initWithUUIDString:secret].UUIDString.lowercaseString isEqual:secret]) {
        complete(Failure(@"Start this VPN from RsXray")); return;
    }
    NEPacketTunnelNetworkSettings *net = [[NEPacketTunnelNetworkSettings alloc] initWithTunnelRemoteAddress:endpoint];
    net.MTU = @1400;
    net.IPv4Settings = [[NEIPv4Settings alloc] initWithAddresses:@[@"198.18.0.1"] subnetMasks:@[@"255.255.255.252"]];
    net.IPv4Settings.includedRoutes = @[NEIPv4Route.defaultRoute];
    net.IPv4Settings.excludedRoutes = @[[[NEIPv4Route alloc] initWithDestinationAddress:endpoint subnetMask:@"255.255.255.255"]];
    net.IPv6Settings = [[NEIPv6Settings alloc] initWithAddresses:@[@"fd76:7273:7872::1"] networkPrefixLengths:@[@64]];
    net.IPv6Settings.includedRoutes = @[NEIPv6Route.defaultRoute];
    net.DNSSettings = [[NEDNSSettings alloc] initWithServers:@[@"1.1.1.1",@"8.8.8.8"]];
    net.DNSSettings.matchDomains = @[@""];
    NSString *config = [NSString stringWithFormat:
        @"tunnel:\n  mtu: 1400\nsocks5:\n  address: 127.0.0.1\n  port: %d\n  username: rsxray\n  password: '%@'\n  udp: udp\n",port,secret];
    dispatch_async(_queue, ^{
        if (self->_engine) { complete(Failure(@"Previous tunnel is stopping")); return; }
        NSUInteger generation = ++self->_generation;
        [self setTunnelNetworkSettings:net completionHandler:^(NSError *error) {
            dispatch_async(self->_queue, ^{
                if (error || self->_generation != generation) { complete(error ?: Failure(@"Start cancelled")); return; }
                int pair[2];
                if (socketpair(AF_UNIX,SOCK_DGRAM,0,pair)!=0) { complete(Failure(@"socketpair failed")); return; }
                const int fd = pair[0], engineFD = pair[1];
                if (fcntl(fd,F_SETFL,O_NONBLOCK)<0 || fcntl(engineFD,F_SETFL,O_NONBLOCK)<0) {
                    close(fd); close(engineFD); complete(Failure(@"Cannot set nonblocking mode")); return;
                }
                self->_socket = fd;
                self->_token = [secret dataUsingEncoding:NSUTF8StringEncoding];
                self->_running = YES;
                self->_startReply = [complete copy];
                self->_probePort = (uint16_t)probePort;
                self->_lastHeartbeat = NSProcessInfo.processInfo.systemUptime;
                self->_readable = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ,fd,0,self->_queue);
                dispatch_source_set_event_handler(self->_readable, ^{ if (self->_running) [self drain]; });
                dispatch_source_set_cancel_handler(self->_readable, ^{ close(fd); });
                dispatch_resume(self->_readable);
                self->_watch = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,self->_queue);
                dispatch_source_set_timer(self->_watch,dispatch_time(DISPATCH_TIME_NOW,500*NSEC_PER_MSEC),500*NSEC_PER_MSEC,0);
                dispatch_source_set_event_handler(self->_watch, ^{
                    if (!self->_running || generation != self->_generation) return;
                    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
                    if (self->_challenge) {
                        if (now >= self->_deadline) [self fail:@"No reply through the HEV/SOCKS tunnel"];
                        else [self sendProbe];
                    } else if (now - self->_lastHeartbeat > 15)
                        [self fail:@"Lost connection to RsXray"];
                });
                dispatch_resume(self->_watch);
                self->_engine = dispatch_group_create();
                dispatch_group_async(self->_engine,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
                    NSData *data = [config dataUsingEncoding:NSUTF8StringEncoding];
                    hev_socks5_tunnel_main_from_str(data.bytes,(unsigned int)data.length,engineFD);
                    close(engineFD);
                    dispatch_async(self->_queue, ^{
                        if (self->_running && generation == self->_generation) [self fail:@"SOCKS engine stopped"];
                    });
                });
                [self beginProbe];
            });
        }];
    });
}

- (void)handleAppMessage:(NSData *)message completionHandler:(void (^)(NSData *))reply {
    dispatch_async(_queue, ^{
        if (!reply) return;
        if (!self->_running || self->_challenge || ![self->_token isEqual:message]) {
            reply(nil);
            return;
        }
        self->_healthReply = [reply copy];
        [self beginProbe];
    });
}
- (void)fail:(NSString *)message {
    if (!_running) return;
    NSError *error = Failure(message);
    BOOL starting = _startReply != nil;
    [self shutdown:error];
    if (!starting) [self cancelTunnelWithError:error];
}
- (void)shutdown:(NSError *)error {
    _generation++;
    if (!_running) return;
    _running = NO;
    _challenge = nil;
    void (^startReply)(NSError *) = _startReply;
    _startReply = nil;
    if (_healthReply) { _healthReply(nil); _healthReply = nil; }
    _token = nil;
    dispatch_source_cancel(_watch);
    dispatch_source_cancel(_readable);
    _watch = nil;
    _readable = nil;
    _socket = -1;
    // A stop can race initialization of HEV's event pipe.
    dispatch_group_t engine = _engine;
    if (engine) {
        for (int i=0; i<10 && dispatch_group_wait(engine,DISPATCH_TIME_NOW)!=0; i++) {
            hev_socks5_tunnel_quit();
            if (dispatch_group_wait(engine,dispatch_time(DISPATCH_TIME_NOW,100*NSEC_PER_MSEC))==0) break;
        }
        if (dispatch_group_wait(engine,DISPATCH_TIME_NOW)==0) {
            _engine = nil;
        } else {
            dispatch_group_notify(engine,_queue,^{
                if (self->_engine == engine) self->_engine = nil;
            });
        }
    }
    if (startReply) startReply(error);
}
- (void)stopTunnelWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))complete {
    dispatch_async(_queue, ^{
        [self shutdown:Failure(@"Tunnel start cancelled")];
        if (!self->_engine) { complete(); return; }
        dispatch_group_t engine = self->_engine;
        dispatch_group_notify(engine,self->_queue,^{
            if (self->_engine == engine) self->_engine = nil;
            complete();
        });
    });
}
@end

int main(void) {
    @autoreleasepool { [NEProvider startSystemExtensionMode]; }
    dispatch_main();
}
