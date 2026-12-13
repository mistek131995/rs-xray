#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <SystemExtensions/SystemExtensions.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <net/if.h>
#import <ifaddrs.h>
#import <netinet/in.h>
#import <stdio.h>
#import <string.h>

static NSString *const ProviderID = @"com.rsxray.RsXray.PacketTunnel";
static NETunnelProviderManager *manager;
static NSDictionary *active;
static BOOL activated;
static NSData *sourceAddress;
static NSDictionary *initialRoute;

// A packet tunnel can itself be the global primary. In that case rank the
// underlying routed Wi-Fi/Ethernet services using the current service order.
// An interface retaining its address does not imply that it still wins.
static NSDictionary *PhysicalRoute(NSDictionary *snapshot) {
    NSDictionary *global = snapshot[@"State:/Network/Global/IPv4"];
    NSString *primary = global[@"PrimaryInterface"];
    NSString *sid = global[@"PrimaryService"];
    if (!primary.length || !sid.length) return nil;
    NSArray *order = snapshot[@"Setup:/Network/Global/IPv4"][@"ServiceOrder"];
    NSArray *candidates = [primary hasPrefix:@"utun"] ? order : @[sid];
    for (NSString *service in candidates) {
        NSString *stateKey = [NSString stringWithFormat:@"State:/Network/Service/%@/IPv4",service];
        NSString *setupKey = [NSString stringWithFormat:@"Setup:/Network/Service/%@/Interface",service];
        NSDictionary *state = snapshot[stateKey];
        NSString *type = snapshot[setupKey][@"Type"];
        if (![type isEqual:@"Ethernet"] && ![type isEqual:@"IEEE80211"]) continue;
        NSString *name = state[@"InterfaceName"], *router = state[@"Router"];
        if (!name.length || !router.length || ![state[@"Addresses"] count]) continue;
        if (![primary hasPrefix:@"utun"] && ![name isEqual:primary]) return nil;
        return @{@"service":service,@"interface":name,@"gateway":router};
    }
    return nil;
}

static NSDictionary *CurrentRoute(void) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL,CFSTR("RsXray route"),NULL,NULL);
    if (!store) return nil;
    NSArray *keys = @[@"State:/Network/Global/IPv4",@"Setup:/Network/Global/IPv4"];
    NSArray *patterns = @[@"State:/Network/Service/[^/]+/IPv4",@"Setup:/Network/Service/[^/]+/Interface"];
    NSDictionary *snapshot = CFBridgingRelease(SCDynamicStoreCopyMultiple(store,
        (__bridge CFArrayRef)keys,(__bridge CFArrayRef)patterns));
    CFRelease(store);
    return PhysicalRoute(snapshot);
}

NSString *RSRouteTest(void) {
    NSMutableDictionary *state = [@{
        @"State:/Network/Global/IPv4":@{@"PrimaryService":@"wifi",@"PrimaryInterface":@"en0"},
        @"Setup:/Network/Global/IPv4":@{@"ServiceOrder":@[@"vpn",@"lan",@"wifi"]},
        @"Setup:/Network/Service/wifi/Interface":@{@"Type":@"IEEE80211"},
        @"Setup:/Network/Service/lan/Interface":@{@"Type":@"Ethernet"},
        @"State:/Network/Service/wifi/IPv4":@{@"InterfaceName":@"en0",@"Router":@"10.0.0.1",@"Addresses":@[@"10.0.0.2"]}
    } mutableCopy];
    NSDictionary *before = PhysicalRoute(state);
    state[@"State:/Network/Global/IPv4"] = @{@"PrimaryService":@"vpn",@"PrimaryInterface":@"utun3"};
    if (![before isEqual:PhysicalRoute(state)]) return @"VPN changed the underlying route";
    state[@"State:/Network/Service/lan/IPv4"] = @{@"InterfaceName":@"en1",@"Router":@"10.1.0.1",@"Addresses":@[@"10.1.0.2"]};
    if (![PhysicalRoute(state)[@"service"] isEqual:@"lan"]) return @"Did not detect new wired route";
    state[@"State:/Network/Global/IPv4"] = @{@"PrimaryService":@"wifi",@"PrimaryInterface":@"en0"};
    if (![before isEqual:PhysicalRoute(state)]) return @"Ignored explicit primary service";
    state[@"State:/Network/Service/wifi/IPv4"] = @{@"InterfaceName":@"en0",@"Router":@"10.0.0.9",@"Addresses":@[@"10.0.0.2"]};
    if ([before isEqual:PhysicalRoute(state)]) return @"Did not detect a changed gateway";
    return nil;
}

static NSData *SourceAddress(NSString *name) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) return nil;
    NSData *address = nil;
    for (struct ifaddrs *p=list; p; p=p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET ||
            !(p->ifa_flags & IFF_UP) || !(p->ifa_flags & IFF_RUNNING) ||
            strcmp(p->ifa_name,name.UTF8String) != 0) continue;
        struct sockaddr_in *a = (struct sockaddr_in *)p->ifa_addr;
        address = [NSData dataWithBytes:&a->sin_addr length:sizeof(a->sin_addr)];
        break;
    }
    freeifaddrs(list);
    return address;
}

static BOOL Wait(dispatch_semaphore_t done, int seconds) {
    return dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,seconds*NSEC_PER_SEC)) == 0;
}

@interface Activation : NSObject <OSSystemExtensionRequestDelegate>
@property(nonatomic,strong) dispatch_semaphore_t done;
@property(nonatomic,copy) NSString *failure;
@end
@implementation Activation
- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
    if (result != OSSystemExtensionRequestCompleted) self.failure = @"Restart macOS to complete VPN installation";
    dispatch_semaphore_signal(self.done);
}
- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    self.failure = error.localizedDescription;
    dispatch_semaphore_signal(self.done);
}
- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
    fprintf(stderr,"[RsXray] Approve the VPN extension in System Settings.\n");
}
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
    actionForReplacingExtension:(OSSystemExtensionProperties *)existing
    withExtension:(OSSystemExtensionProperties *)replacement {
    return OSSystemExtensionReplacementActionReplace;
}
@end

static NSString *Activate(void) {
    if (activated) return nil;
    Activation *delegate = [Activation new];
    delegate.done = dispatch_semaphore_create(0);
    OSSystemExtensionRequest *request = [OSSystemExtensionRequest
        activationRequestForExtension:ProviderID queue:dispatch_get_main_queue()];
    request.delegate = delegate;
    [OSSystemExtensionManager.sharedManager submitRequest:request];
    if (!Wait(delegate.done,120)) return @"Timeout awaiting system extension approval";
    if (delegate.failure) return delegate.failure;
    activated = YES;
    return nil;
}

static NSString *Prepare(void) {
    NSString *activation = Activate();
    if (activation) return activation;
    __block NSArray *available;
    __block NSError *failure;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray *list,NSError *error) {
        failure = error;
        available = list;
        dispatch_semaphore_signal(done);
    }];
    if (!Wait(done,30)) return @"Timeout reading VPN configurations";
    if (failure) return failure.localizedDescription;
    manager = nil;
    for (NETunnelProviderManager *candidate in available) {
        NETunnelProviderProtocol *proto = (NETunnelProviderProtocol *)candidate.protocolConfiguration;
        if ([proto.providerBundleIdentifier isEqual:ProviderID]) { manager = candidate; break; }
    }
    if (!manager) {
        manager = [NETunnelProviderManager new];
        NETunnelProviderProtocol *proto = [NETunnelProviderProtocol new];
        proto.providerBundleIdentifier = ProviderID;
        proto.serverAddress = @"RsXray";
        manager.protocolConfiguration = proto;
        manager.localizedDescription = @"RsXray";
    }
    if (manager.enabled) return nil;
    manager.enabled = YES;
    [manager saveToPreferencesWithCompletionHandler:^(NSError *error) {
        failure = error;
        dispatch_semaphore_signal(done);
    }];
    if (!Wait(done,120)) return @"Timeout awaiting VPN configuration approval";
    if (failure) return failure.localizedDescription;
    [manager loadFromPreferencesWithCompletionHandler:^(NSError *error) {
        failure = error;
        dispatch_semaphore_signal(done);
    }];
    if (!Wait(done,30)) return @"Timeout reloading VPN configuration";
    return failure.localizedDescription;
}

static NSString *Heartbeat(void) {
    if (!active || manager.connection.status != NEVPNStatusConnected)
        return @"VPN disconnected";
    if (![initialRoute isEqual:CurrentRoute()] ||
        ![sourceAddress isEqual:SourceAddress(active[@"interface"])]) return @"Physical network changed";
    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    NSData *token = [active[@"secret"] dataUsingEncoding:NSUTF8StringEncoding];
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    NSError *error = nil;
    BOOL sent = [session sendProviderMessage:token returnError:&error responseHandler:^(NSData *reply) {
        ok = [reply isEqual:token];
        dispatch_semaphore_signal(done);
    }];
    if (!sent || !Wait(done,3) || !ok) return error.localizedDescription ?: @"VPN provider not responding";
    return nil;
}

NSString *RSTunnel(NSString *action, NSDictionary *args) {
    // Only the serial connection worker calls this entry point.
    if ([action isEqual:@"heartbeat"]) return Heartbeat();
    if ([action isEqual:@"stop"]) {
        if (!active) return nil;
        [manager.connection stopVPNTunnel];
        for (int i=0;i<100;i++) {
            NEVPNStatus status = manager.connection.status;
            if (status == NEVPNStatusDisconnected || status == NEVPNStatusInvalid) {
                active = nil;
                return nil;
            }
            [NSThread sleepForTimeInterval:0.1];
        }
        return @"VPN did not stop in time";
    }
    initialRoute = CurrentRoute();
    if (![initialRoute[@"interface"] isEqual:args[@"interface"]]) return @"Physical IPv4 route changed or unavailable";
    sourceAddress = SourceAddress(args[@"interface"]);
    if (!sourceAddress) return @"TUN requires an active IPv4 network";
    NSString *failure = Prepare();
    if (failure) return failure;
    if (![initialRoute isEqual:CurrentRoute()]) return @"Network changed while awaiting VPN approval";
    if (manager.connection.status != NEVPNStatusDisconnected) return @"VPN already active or unavailable";
    NSError *error = nil;
    if (![manager.connection startVPNTunnelWithOptions:args andReturnError:&error])
        return error.localizedDescription ?: @"Cannot start VPN";
    active = args;
    for (int i=0;i<300;i++) {
        if (manager.connection.status == NEVPNStatusConnected) return Heartbeat();
        if (i > 10 && manager.connection.status == NEVPNStatusDisconnected) break;
        [NSThread sleepForTimeInterval:0.1];
    }
    return @"Packet tunnel failed to connect. Check extension approval and signing.";
}
