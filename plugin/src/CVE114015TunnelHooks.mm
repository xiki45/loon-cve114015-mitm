#import "CVE114015Common.h"
#import "CVE114015TLSServerCore.h"

#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <pthread.h>

#include <arpa/inet.h>

#include <openssl/ssl.h>
#include <openssl/x509.h>

@interface CVE114015UpstreamInfo : NSObject
@property(nonatomic, copy) NSArray<NSData *> *certificateChain;
@property(nonatomic, copy) NSString *serverName;
@property(nonatomic) BOOL hasH2;
@property(nonatomic) BOOL consumed;
@property(nonatomic, strong) NSDate *createdAt;
@end

@implementation CVE114015UpstreamInfo
@end

@interface CVE114015ProbeContext : NSObject
@property(nonatomic, copy) NSString *host;
@property(nonatomic) NSInteger port;
@property(nonatomic, copy) NSArray<NSData *> *chain;
@property(nonatomic) BOOL hasH2;
@property(nonatomic) BOOL finished;
@property(nonatomic) BOOL success;
@property(nonatomic, copy) NSString *failure;
@property(nonatomic, strong) id probe;
@property(nonatomic, strong) id probeConnection;
@property(nonatomic, strong) id originalConnection;
@property(nonatomic, strong) dispatch_queue_t queue;
@property(nonatomic, strong) dispatch_semaphore_t semaphore;
@end

@implementation CVE114015ProbeContext
@end

@interface CVE114015RuleSearchState : NSObject
@property(nonatomic, strong) id proxy;
@property(nonatomic, strong) id rule;
@property(nonatomic, copy) NSString *failure;
@property(nonatomic) BOOL finished;
@end

@implementation CVE114015RuleSearchState
@end

@interface CVE114015RuleSearchObserver : NSObject
@property(nonatomic, strong) CVE114015RuleSearchState *state;
@property(nonatomic, strong) dispatch_semaphore_t semaphore;
@end

@implementation CVE114015RuleSearchObserver

- (void)ruleSearch:(id)ruleSearch
    didSearchRuleSuccess:(id)rule
    ruleSearchTime:(double)searchTime
    proxy:(id)proxy
    policyPath:(id)policyPath
    dnsV4Result:(id)dnsV4Result
    dnsV6Result:(id)dnsV6Result
    dnsQueryState:(int)dnsQueryState
{
    (void)ruleSearch;
    (void)searchTime;
    (void)policyPath;
    (void)dnsV4Result;
    (void)dnsV6Result;
    (void)dnsQueryState;
    @synchronized(self.state) {
        if (self.state.finished)
            return;
        self.state.finished = YES;
        self.state.rule = rule;
        self.state.proxy = proxy;
        self.state.failure = proxy != nil ? nil : @"probe-rule-no-proxy";
    }
    dispatch_semaphore_signal(self.semaphore);
}

@end

namespace {

struct CVE114015PendingServer {
    BOOL active;
    BOOL valid;
    BOOL enableH2;
    void *info;
};

_Thread_local CVE114015PendingServer gPendingServer;
char gUpstreamInfoKey;
char gServerCoreKey;
char gProbeContextKey;

IMP gLNMitmTLSClientHandshakeOriginal;
IMP gLNMitmProxyDidGetPeerCertOriginal;
IMP gLNMitmProxyDidDisconnectOriginal;
IMP gLNMitmIngressStartServerOriginal;
IMP gLNMitmTLSServerInitOriginal;
IMP gLNMitmTLSServerPendingInputOriginal;
IMP gLNMitmTLSServerPendingOutputOriginal;
IMP gLNMitmTLSServerFailOriginal;
IMP gLNMitmTLSServerReceiveOriginal;
IMP gLNMitmTLSServerHandshakeOriginal;
IMP gLNMitmTLSServerTakeOriginal;
IMP gLNMitmTLSServerReadOriginal;
IMP gLNMitmTLSServerWriteOriginal;
IMP gLNMitmTLSServerShutdownOriginal;
IMP gLNMitmTLSServerReadyOriginal;
IMP gLNMitmTLSServerClosedOriginal;
IMP gLNMitmTLSServerErrorOriginal;
NSMutableDictionary<NSString *, NSMutableArray<CVE114015UpstreamInfo *> *> *
    gPendingByHost;
NSMutableDictionary<NSString *, NSDate *> *gProxyPeerCapturedAt;
BOOL gProxyPeerHookInstalled;

} // namespace

static IMP CVE114015ReplaceMethod(Class cls, SEL selector, IMP replacement)
{
    Method method = class_getInstanceMethod(cls, selector);
    if (method == NULL)
        return NULL;
    IMP original = method_getImplementation(method);
    class_replaceMethod(cls, selector, replacement,
        method_getTypeEncoding(method));
    return original;
}

static void *CVE114015LookupSymbol(const char *name)
{
    return dlsym(RTLD_DEFAULT, name);
}

static const void *CVE114015ReadObjectIvar(id object, const char *name)
{
    Ivar ivar = class_getInstanceVariable(object_getClass(object), name);
    if (ivar == NULL)
        return NULL;
    ptrdiff_t offset = ivar_getOffset(ivar);
    return *(const void * const *)((const char *)(__bridge const void *)object
        + offset);
}

static NSData *CVE114015SerializeX509(void *x509)
{
    typedef int (*I2DFunction)(const X509 *, unsigned char **);
    static I2DFunction i2dX509;
    if (i2dX509 == NULL)
        i2dX509 = reinterpret_cast<I2DFunction>(
            CVE114015LookupSymbol("i2d_X509"));
    if (i2dX509 == NULL || x509 == NULL)
        return nil;
    int length = i2dX509(static_cast<const X509 *>(x509), nullptr);
    if (length <= 0)
        return nil;
    NSMutableData *data = [NSMutableData dataWithLength:
        static_cast<NSUInteger>(length)];
    unsigned char *cursor =
        static_cast<unsigned char *>(data.mutableBytes);
    if (i2dX509(static_cast<const X509 *>(x509), &cursor) != length)
        return nil;
    return data;
}

static NSArray<NSData *> *CVE114015CopyPeerChain(void *ssl)
{
    typedef const STACK_OF(X509) *(*PeerChainFunction)(const SSL *);
    typedef int (*StackCountFunction)(const OPENSSL_STACK *);
    typedef void *(*StackValueFunction)(const OPENSSL_STACK *, int);
    static PeerChainFunction peerChain;
    static StackCountFunction stackCount;
    static StackValueFunction stackValue;
    if (peerChain == NULL)
        peerChain = reinterpret_cast<PeerChainFunction>(
            CVE114015LookupSymbol("SSL_get_peer_cert_chain"));
    if (stackCount == NULL)
        stackCount = reinterpret_cast<StackCountFunction>(
            CVE114015LookupSymbol("OPENSSL_sk_num"));
    if (stackValue == NULL)
        stackValue = reinterpret_cast<StackValueFunction>(
            CVE114015LookupSymbol("OPENSSL_sk_value"));
    if (peerChain == NULL || stackCount == NULL || stackValue == NULL
        || ssl == NULL)
        return nil;

    const STACK_OF(X509) *chain =
        peerChain(static_cast<const SSL *>(ssl));
    if (chain == NULL)
        return nil;
    const int count = stackCount(
        reinterpret_cast<const OPENSSL_STACK *>(chain));
    if (count <= 0 || count > 64)
        return nil;
    NSMutableArray<NSData *> *result =
        [NSMutableArray arrayWithCapacity:static_cast<NSUInteger>(count)];
    for (int index = 0; index < count; index++) {
        void *certificate = stackValue(
            reinterpret_cast<const OPENSSL_STACK *>(chain), index);
        NSData *der = CVE114015SerializeX509(certificate);
        if (der.length == 0)
            return nil;
        [result addObject:der];
    }
    return result;
}

static NSData *CVE114015CopyPeerCertificate(void *ssl)
{
    typedef void *(*GetPeerCertificateFunction)(const SSL *);
    typedef void (*FreeX509Function)(X509 *);
    GetPeerCertificateFunction getPeerCertificate =
        reinterpret_cast<GetPeerCertificateFunction>(
            CVE114015LookupSymbol("SSL_get1_peer_certificate"));
    BOOL owned = getPeerCertificate != nullptr;
    if (getPeerCertificate == nullptr) {
        getPeerCertificate = reinterpret_cast<GetPeerCertificateFunction>(
            CVE114015LookupSymbol("SSL_get0_peer_certificate"));
    }
    if (getPeerCertificate == nullptr || ssl == nullptr)
        return nil;
    void *certificate = getPeerCertificate(static_cast<const SSL *>(ssl));
    if (certificate == nullptr)
        return nil;
    NSData *der = CVE114015SerializeX509(certificate);
    if (owned) {
        FreeX509Function freeCertificate = reinterpret_cast<FreeX509Function>(
            CVE114015LookupSymbol("X509_free"));
        if (freeCertificate != nullptr)
            freeCertificate(static_cast<X509 *>(certificate));
    }
    return der;
}

static NSArray<NSData *> *CVE114015CompletePeerChain(void *ssl)
{
    NSArray<NSData *> *existing = CVE114015CopyPeerChain(ssl);
    NSMutableArray<NSData *> *chain = existing != nil
        ? [existing mutableCopy] : [NSMutableArray array];
    NSData *peer = CVE114015CopyPeerCertificate(ssl);
    if (peer.length > 0
        && (chain.count == 0
            || ![chain.firstObject isEqualToData:peer])) {
        [chain insertObject:peer atIndex:0];
    }
    return chain;
}

static NSString *CVE114015ReadStringIvar(id object, const char *name)
{
    const void *value = CVE114015ReadObjectIvar(object, name);
    if (value == NULL)
        return nil;
    id objectValue = (__bridge id)value;
    return [objectValue isKindOfClass:NSString.class] ? objectValue : nil;
}

static void *CVE114015SSLFromSocket(id socket, NSString **serverName)
{
    id current = socket;
    NSString *name = nil;
    for (NSUInteger depth = 0; current != nil && depth < 8; depth++) {
        NSString *sni = CVE114015ReadStringIvar(current, "_tlsSNI");
        if (sni.length > 0)
            name = sni;
        NSString *server = CVE114015ReadStringIvar(current, "_serverName");
        if (server.length > 0)
            name = server;
        id dctls = (__bridge id)CVE114015ReadObjectIvar(current, "_dctls");
        id tls = (__bridge id)CVE114015ReadObjectIvar(current, "_tls");
        id nested = dctls != nil ? dctls : tls;
        NSString *nestedSNI = CVE114015ReadStringIvar(nested, "_tlsSNI");
        if (nestedSNI.length > 0)
            name = nestedSNI;
        void *ssl = const_cast<void *>(
            CVE114015ReadObjectIvar(current, "_ssl"));
        if (ssl == NULL) {
            ssl = const_cast<void *>(
                CVE114015ReadObjectIvar(current, "ssl_connect"));
        }
        if (ssl != NULL) {
            if (name.length == 0)
                name = CVE114015ReadStringIvar(socket, "_host");
            if (serverName != NULL)
                *serverName = name;
            return ssl;
        }
        if (nested == nil)
            nested = (__bridge id)CVE114015ReadObjectIvar(current, "_socket");
        if (nested == nil || nested == current)
            break;
        current = nested;
    }
    if (name.length == 0)
        name = CVE114015ReadStringIvar(socket, "_host");
    if (serverName != NULL)
        *serverName = name;
    return nullptr;
}

static BOOL CVE114015EnqueueUpstreamChain(NSArray<NSData *> *chain,
    NSString *serverName, BOOL hasH2, id owner, NSString *source)
{
    if (chain.count == 0 || serverName.length == 0) {
        CVE114015Log(@"chain unavailable host=%@ certs=%lu source=%@",
            serverName ?: @"<missing>",
            (unsigned long)chain.count, source);
        return NO;
    }
    if (![CVE114015TLSServerCore chain:chain matchesHost:serverName]) {
        CVE114015Log(@"chain host mismatch host=%@ certs=%lu source=%@",
            serverName, (unsigned long)chain.count, source);
        return NO;
    }
    if (owner != nil
        && objc_getAssociatedObject(owner, &gUpstreamInfoKey) != nil) {
        return NO;
    }

    CVE114015UpstreamInfo *info = [[CVE114015UpstreamInfo alloc] init];
    info.certificateChain = chain;
    info.serverName = serverName;
    info.hasH2 = hasH2;
    info.createdAt = [NSDate date];
    if (owner != nil) {
        objc_setAssociatedObject(owner, &gUpstreamInfoKey, info,
            OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    CVE114015Log(@"captured upstream chain host=%@ certs=%lu h2=%d source=%@",
        serverName, (unsigned long)chain.count, hasH2, source);
    return YES;
}

static void CVE114015MarkProxyPeerCapture(NSString *serverName)
{
    if (serverName.length == 0)
        return;
    NSString *key = serverName.lowercaseString;
    @synchronized(gProxyPeerCapturedAt) {
        gProxyPeerCapturedAt[key] = [NSDate date];
    }
}

static BOOL CVE114015ProxyCapturedRecently(NSString *serverName)
{
    if (serverName.length == 0)
        return NO;
    NSString *key = serverName.lowercaseString;
    NSDate *cutoff = [NSDate dateWithTimeIntervalSinceNow:-30.0];
    @synchronized(gProxyPeerCapturedAt) {
        NSDate *capturedAt = gProxyPeerCapturedAt[key];
        if (capturedAt == nil
            || [capturedAt compare:cutoff] == NSOrderedAscending) {
            [gProxyPeerCapturedAt removeObjectForKey:key];
            return NO;
        }
        return YES;
    }
}

static void CVE114015CaptureUpstreamInfo(id client)
{
    if (!CVE114015ModeEnabledAndSupported()
        || objc_getAssociatedObject(client, &gUpstreamInfoKey) != nil)
        return;
    void *ssl = const_cast<void *>(CVE114015ReadObjectIvar(client, "_ssl"));
    if (ssl == NULL)
        return;
    NSString *serverName = CVE114015ReadStringIvar(client, "_serverName");
    BOOL hasH2 = NO;
    SEL hasH2Selector = @selector(hasH2);
    if ([client respondsToSelector:hasH2Selector]) {
        hasH2 = ((BOOL (*)(id, SEL))objc_msgSend)(client, hasH2Selector);
    }
    CVE114015EnqueueUpstreamChain(CVE114015CompletePeerChain(ssl),
        serverName, hasH2, client, @"LNMitmTLSClient");
}

static id CVE114015SendObject(id object, SEL selector)
{
    if (object == nil || ![object respondsToSelector:selector])
        return nil;
    return ((id (*)(id, SEL))objc_msgSend)(object, selector);
}

static NSInteger CVE114015SendInteger(id object, SEL selector)
{
    if (object == nil || ![object respondsToSelector:selector])
        return 0;
    return ((NSInteger (*)(id, SEL))objc_msgSend)(object, selector);
}

static BOOL CVE114015SendBool(id object, SEL selector)
{
    if (object == nil || ![object respondsToSelector:selector])
        return NO;
    return ((BOOL (*)(id, SEL))objc_msgSend)(object, selector);
}

static void CVE114015SendSetObject(id object, SEL selector, id value)
{
    if (object == nil || ![object respondsToSelector:selector])
        return;
    ((void (*)(id, SEL, id))objc_msgSend)(object, selector, value);
}

static void CVE114015SendSetInteger(id object, SEL selector, NSInteger value)
{
    if (object == nil || ![object respondsToSelector:selector])
        return;
    ((void (*)(id, SEL, NSInteger))objc_msgSend)(object, selector, value);
}

static void CVE114015SendSetBool(id object, SEL selector, BOOL value)
{
    if (object == nil || ![object respondsToSelector:selector])
        return;
    ((void (*)(id, SEL, BOOL))objc_msgSend)(object, selector, value);
}

static void CVE114015FinishProbe(CVE114015ProbeContext *probe,
    NSArray<NSData *> *chain, BOOL hasH2, NSString *failure)
{
    if (probe == nil)
        return;
    @synchronized(probe) {
        if (probe.finished)
            return;
        probe.finished = YES;
        probe.chain = failure == nil ? [chain copy] : nil;
        probe.hasH2 = hasH2;
        probe.failure = failure;
        probe.success = failure == nil && chain.count > 0;
    }
    dispatch_semaphore_signal(probe.semaphore);
}

static id CVE114015OriginalConnectionForChannel(id channel)
{
    id transport = (__bridge id)CVE114015ReadObjectIvar(channel,
        "_transport");
    id remote = CVE114015SendObject(transport, NSSelectorFromString(
        @"delegate"));
    return CVE114015SendObject(remote, NSSelectorFromString(@"connection"));
}

static id CVE114015CreateProbeConnection(id original, NSString *host,
    NSInteger port, dispatch_queue_t queue, NSString **failure)
{
    Class connectionClass = NSClassFromString(@"LNConnection");
    SEL initSelector = NSSelectorFromString(@"initWithHost:port:");
    if (connectionClass == nil
        || ![connectionClass instancesRespondToSelector:initSelector]) {
        if (failure != NULL)
            *failure = @"probe-connection-class";
        return nil;
    }
    id probe = ((id (*)(id, SEL, id, NSInteger))objc_msgSend)(
        [connectionClass alloc], initSelector, host, port);
    if (probe == nil) {
        if (failure != NULL)
            *failure = @"probe-connection-init";
        return nil;
    }

    CVE114015SendSetInteger(probe, NSSelectorFromString(@"setConnType:"),
        0x204);
    CVE114015SendSetBool(probe, NSSelectorFromString(
        @"setFromMitmIngress:"), YES);
    CVE114015SendSetObject(probe, NSSelectorFromString(
        @"setDelegateQueue:"), queue);
    CVE114015SendSetObject(probe, NSSelectorFromString(@"setSni:"), host);
    CVE114015SendSetBool(probe, NSSelectorFromString(@"setAlpnIsH2:"), NO);

    if (original == nil)
        return probe;
    if (CVE114015SendBool(original, NSSelectorFromString(
            @"usesProxyChain"))) {
        if (failure != NULL)
            *failure = @"probe-proxy-chain-unsupported";
        return nil;
    }

    id currentProxy = CVE114015SendObject(original, NSSelectorFromString(
        @"currentProxy"));
    if (currentProxy != nil) {
        CVE114015SendSetObject(probe, NSSelectorFromString(
            @"setCurrentProxy:"), currentProxy);
    }

    NSArray *fields = @[
        @"sourceIp", @"uuid", @"sniReplaceRemoteKey", @"specificPolicy"
    ];
    for (NSString *field in fields) {
        SEL getter = NSSelectorFromString(field);
        NSMutableString *setterName = [NSMutableString stringWithString:
            @"set"];
        [setterName appendString:[field substringToIndex:1].uppercaseString];
        [setterName appendString:[field substringFromIndex:1]];
        [setterName appendString:@":"];
        id value = CVE114015SendObject(original, getter);
        if (value != nil)
            CVE114015SendSetObject(probe, NSSelectorFromString(setterName),
                value);
    }

    NSArray *integerFields = @[
        @"hostType", @"remoteUseDNSType", @"connectionId", @"tunnelType",
        @"sourcePort", @"chainSessionId", @"chainNeId"
    ];
    for (NSString *field in integerFields) {
        SEL getter = NSSelectorFromString(field);
        NSMutableString *setterName = [NSMutableString stringWithString:
            @"set"];
        [setterName appendString:[field substringToIndex:1].uppercaseString];
        [setterName appendString:[field substringFromIndex:1]];
        [setterName appendString:@":"];
        CVE114015SendSetInteger(probe, NSSelectorFromString(setterName),
            CVE114015SendInteger(original, getter));
    }

    NSArray *passedChain = CVE114015SendObject(original,
        NSSelectorFromString(@"passedChainNodes"));
    if (passedChain.count > 0) {
        CVE114015SendSetObject(probe, NSSelectorFromString(
            @"setPassedChainNodes:"), [passedChain copy]);
    }
    if (CVE114015SendBool(original, NSSelectorFromString(@"insecure"))) {
        CVE114015SendSetBool(probe, NSSelectorFromString(@"setInsecure:"),
            YES);
    }

    struct in_addr ipv4;
    struct in6_addr ipv6;
    NSInteger hostType = 0;
    if (inet_pton(AF_INET, host.UTF8String, &ipv4) == 1)
        hostType = 4;
    else if (inet_pton(AF_INET6, host.UTF8String, &ipv6) == 1)
        hostType = 6;
    CVE114015SendSetInteger(probe, NSSelectorFromString(@"setHostType:"),
        hostType);
    return probe;
}

static BOOL CVE114015ProxyIsReject(id proxy)
{
    if (proxy == nil)
        return YES;
    if (CVE114015SendBool(proxy, NSSelectorFromString(@"isRejectProxy")))
        return YES;
    if (CVE114015SendBool(proxy, NSSelectorFromString(@"isNoDropReject")))
        return YES;
    NSInteger proxyType = CVE114015SendInteger(proxy,
        NSSelectorFromString(@"proxyType"));
    return proxyType == 4 || proxyType == 5;
}

static NSString *CVE114015ProbeRequestURL(NSString *host, NSInteger port)
{
    if (host.length == 0)
        return nil;
    NSString *authority = host;
    if ([host rangeOfString:@":"].location != NSNotFound
        && ![host hasPrefix:@"["]) {
        authority = [NSString stringWithFormat:@"[%@]", host];
    }
    if (port == 443 || port <= 0)
        return [NSString stringWithFormat:@"https://%@/", authority];
    return [NSString stringWithFormat:@"https://%@:%ld/", authority,
        (long)port];
}

static id CVE114015ResolveProbeProxy(id originalConnection,
    id probeConnection, NSString *host, NSInteger port,
    dispatch_queue_t queue, NSString **failure, NSString **policyPath)
{
    Class searchClass = NSClassFromString(@"LNRuleSearch");
    SEL initSelector = NSSelectorFromString(
        @"initWithConnection:delegateQueue:");
    SEL setDelegateSelector = NSSelectorFromString(@"setDelegate:");
    SEL setRequestURLSelector = NSSelectorFromString(@"setRequestUrl:");
    SEL setRequestUASelector = NSSelectorFromString(@"setRequestUA:");
    SEL searchSelector = NSSelectorFromString(@"searchRuleAndProxy:");
    if (searchClass == nil
        || ![searchClass instancesRespondToSelector:initSelector]
        || ![searchClass instancesRespondToSelector:setDelegateSelector]
        || ![searchClass instancesRespondToSelector:searchSelector]) {
        if (failure != NULL)
            *failure = @"probe-rule-class";
        return nil;
    }

    id search = ((id (*)(id, SEL, id, id))objc_msgSend)(
        [searchClass alloc], initSelector, probeConnection, queue);
    if (search == nil) {
        if (failure != NULL)
            *failure = @"probe-rule-init";
        return nil;
    }

    CVE114015SendSetObject(search, setRequestURLSelector,
        CVE114015ProbeRequestURL(host, port));
    id requestHeader = CVE114015SendObject(originalConnection,
        NSSelectorFromString(@"requestHeader"));
    id userAgent = CVE114015SendObject(requestHeader,
        NSSelectorFromString(@"useragent"));
    if ([userAgent isKindOfClass:NSString.class]
        && [userAgent length] > 0) {
        CVE114015SendSetObject(search, setRequestUASelector,
            [userAgent copy]);
    }

    CVE114015RuleSearchState *state =
        [[CVE114015RuleSearchState alloc] init];
    CVE114015RuleSearchObserver *observer =
        [[CVE114015RuleSearchObserver alloc] init];
    observer.state = state;
    observer.semaphore = dispatch_semaphore_create(0);
    CVE114015SendSetObject(search, setDelegateSelector, observer);

    id specificPolicy = CVE114015SendObject(originalConnection,
        NSSelectorFromString(@"specificPolicy"));
    ((void (*)(id, SEL, id))objc_msgSend)(search, searchSelector,
        specificPolicy);

    long waitResult = dispatch_semaphore_wait(observer.semaphore,
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)));
    CVE114015SendSetObject(search, setDelegateSelector, nil);

    id proxy = nil;
    @synchronized(state) {
        if (waitResult != 0) {
            if (failure != NULL)
                *failure = @"probe-rule-timeout";
        } else if (state.proxy == nil) {
            if (failure != NULL)
                *failure = state.failure ?: @"probe-rule-no-proxy";
        } else if (CVE114015ProxyIsReject(state.proxy)) {
            if (failure != NULL)
                *failure = @"probe-policy-reject";
        } else {
            proxy = state.proxy;
            CVE114015SendSetObject(probeConnection,
                NSSelectorFromString(@"setRule:"), state.rule);
            CVE114015SendSetObject(probeConnection,
                NSSelectorFromString(@"setCurrentProxy:"), state.proxy);
            CVE114015SendSetObject(probeConnection,
                NSSelectorFromString(@"setProxyName:"),
                CVE114015SendObject(state.proxy,
                    NSSelectorFromString(@"nickName")));
            if (policyPath != NULL) {
                id path = CVE114015SendObject(search,
                    NSSelectorFromString(@"searchPolicyPath"));
                *policyPath = [path isKindOfClass:NSArray.class]
                    ? [path componentsJoinedByString:@", "] : nil;
            }
        }
    }
    return proxy;
}

static CVE114015ProbeContext *CVE114015StartUpstreamProbe(
    NSString *host, NSInteger port, id originalConnection,
    id originalRemote, NSString **failure)
{
    Class proxyClass = NSClassFromString(@"LNMitmProxyRemoteSocket");
    SEL initSelector = NSSelectorFromString(@"initWithRawSocket:");
    SEL openSelector = NSSelectorFromString(@"openSocketWithConnection:");
    if (proxyClass == nil
        || ![proxyClass instancesRespondToSelector:initSelector]
        || ![proxyClass instancesRespondToSelector:openSelector]) {
        if (failure != NULL)
            *failure = @"probe-proxy-class";
        return nil;
    }

    CVE114015ProbeContext *probe = [[CVE114015ProbeContext alloc] init];
    probe.host = host;
    probe.port = port;
    probe.originalConnection = originalConnection;
    probe.queue = dispatch_queue_create("com.ruikq.decar.cve114015.probe",
        DISPATCH_QUEUE_SERIAL);
    probe.semaphore = dispatch_semaphore_create(0);

    id probeConnection = CVE114015CreateProbeConnection(originalConnection,
        host, port, probe.queue, failure);
    if (probeConnection == nil)
        return nil;
    probe.probeConnection = probeConnection;

    if (CVE114015SendObject(probeConnection,
            NSSelectorFromString(@"currentProxy")) == nil) {
        NSString *policyPath = nil;
        CFAbsoluteTime ruleStarted = CFAbsoluteTimeGetCurrent();
        id resolvedProxy = CVE114015ResolveProbeProxy(originalConnection,
            probeConnection, host, port, probe.queue, failure,
            &policyPath);
        if (resolvedProxy == nil)
            return nil;
        CVE114015Log(@"probe rule host=%@ proxy=%@ type=%ld path=%@ "
            "elapsed=%.2fs", host,
            CVE114015SendObject(resolvedProxy,
                NSSelectorFromString(@"nickName")) ?: @"<unnamed>",
            (long)CVE114015SendInteger(resolvedProxy,
                NSSelectorFromString(@"proxyType")),
            policyPath.length > 0 ? policyPath : @"<none>",
            CFAbsoluteTimeGetCurrent() - ruleStarted);
    }

    id socket = ((id (*)(id, SEL, id))objc_msgSend)(
        [proxyClass alloc], initSelector, nil);
    if (socket == nil) {
        if (failure != NULL)
            *failure = @"probe-proxy-init";
        return nil;
    }
    probe.probe = socket;
    CVE114015SendSetInteger(socket, NSSelectorFromString(@"setTunnelId:"),
        CVE114015SendInteger(originalRemote, NSSelectorFromString(
            @"tunnelId")));
    objc_setAssociatedObject(socket, &gProbeContextKey, probe,
        OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    ((void (*)(id, SEL, id))objc_msgSend)(socket, openSelector,
        probeConnection);
    return probe;
}

static void CVE114015DisposeProbe(CVE114015ProbeContext *probe)
{
    if (probe == nil)
        return;
    id socket = probe.probe;
    dispatch_queue_t queue = probe.queue;
    probe.probe = nil;
    probe.probeConnection = nil;
    if (socket == nil)
        return;
    dispatch_queue_t cleanupQueue = queue != NULL ? queue
        : dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC),
        cleanupQueue, ^{
            objc_setAssociatedObject(socket, &gProbeContextKey, nil,
                OBJC_ASSOCIATION_RETAIN_NONATOMIC);
            SEL disconnect = NSSelectorFromString(@"disconnectWithError:");
            if ([socket respondsToSelector:disconnect]) {
                ((void (*)(id, SEL, id))objc_msgSend)(socket, disconnect,
                    nil);
            }
        });
}

static void CVE114015ProxySocketDidGetPeerCert(id self, SEL command,
    id socket, void *peerCertificate, BOOL alpnHasH2)
{
    CVE114015ProbeContext *probe = objc_getAssociatedObject(self,
        &gProbeContextKey);
    if (probe != nil) {
        NSString *serverName = nil;
        void *ssl = CVE114015SSLFromSocket(socket, &serverName);
        NSArray<NSData *> *chain = ssl != NULL
            ? CVE114015CompletePeerChain(ssl) : nil;
        NSString *failure = nil;
        if (ssl == NULL)
            failure = @"probe-ssl-unavailable";
        else if (chain.count == 0)
            failure = @"probe-chain-empty";
        else if (![CVE114015TLSServerCore chain:chain
                                      matchesHost:probe.host])
            failure = @"probe-host-mismatch";
        CVE114015Log(@"probe peer cert host=%@ socket=%@ ssl=%d certs=%lu "
            "h2=%d result=%@", probe.host,
            NSStringFromClass(object_getClass(socket)), ssl != NULL,
            (unsigned long)chain.count, alpnHasH2,
            failure ?: @"ok");
        CVE114015FinishProbe(probe, failure == nil ? chain : nil,
            alpnHasH2, failure);
        return;
    }
    if (CVE114015ModeEnabledAndSupported()) {
        NSString *serverName = nil;
        void *ssl = CVE114015SSLFromSocket(socket, &serverName);
        if (serverName.length == 0)
            serverName = CVE114015ReadStringIvar(self, "_serverName");
        if (ssl != NULL) {
            if (CVE114015EnqueueUpstreamChain(
                    CVE114015CompletePeerChain(ssl), serverName, alpnHasH2,
                    self, @"proxy-peer")) {
                CVE114015MarkProxyPeerCapture(serverName);
            }
        } else {
            CVE114015Log(@"proxy peer ssl unavailable host=%@ socket=%@ cert=%d",
                serverName ?: @"<missing>",
                NSStringFromClass(object_getClass(socket)),
                peerCertificate != nullptr);
        }
    }
    if (gLNMitmProxyDidGetPeerCertOriginal != NULL) {
        ((void (*)(id, SEL, id, void *, BOOL))
            gLNMitmProxyDidGetPeerCertOriginal)(self, command, socket,
                peerCertificate, alpnHasH2);
    }
}

static BOOL CVE114015ProxySocketDidDisconnect(id self, SEL command,
    id socket, id error)
{
    CVE114015ProbeContext *probe = objc_getAssociatedObject(self,
        &gProbeContextKey);
    if (probe != nil) {
        CVE114015Log(@"probe disconnected host=%@ error=%@", probe.host,
            error ?: @"<none>");
        CVE114015FinishProbe(probe, nil, NO, @"probe-disconnected");
    }
    if (gLNMitmProxyDidDisconnectOriginal != NULL) {
        return ((BOOL (*)(id, SEL, id, id))
            gLNMitmProxyDidDisconnectOriginal)(self, command, socket, error);
    }
    return NO;
}

static void CVE114015TLSClientHandshake(id self, SEL command)
{
    if (gLNMitmTLSClientHandshakeOriginal != NULL) {
        ((void (*)(id, SEL))gLNMitmTLSClientHandshakeOriginal)(
            self, command);
    }
    if (!CVE114015ModeEnabledAndSupported())
        return;
    BOOL ready = NO;
    SEL readySelector = @selector(ready);
    if ([self respondsToSelector:readySelector]) {
        ready = ((BOOL (*)(id, SEL))objc_msgSend)(self, readySelector);
    }
    if (ready) {
        if (CVE114015ProxyCapturedRecently(
                CVE114015ReadStringIvar(self, "_serverName"))) {
            CVE114015Log(@"late upstream handshake host=%@ source=LNMitmTLSClient",
                CVE114015ReadStringIvar(self, "_serverName") ?: @"<missing>");
        } else {
            CVE114015CaptureUpstreamInfo(self);
        }
    }
}

static NSString *CVE114015ChannelServerName(id channel, id explicitName)
{
    if ([explicitName isKindOfClass:NSString.class]
        && [explicitName length] > 0)
        return explicitName;
    id context = (__bridge id)CVE114015ReadObjectIvar(channel, "_context");
    if (context != nil && [context respondsToSelector:@selector(sni)]) {
        id value = ((id (*)(id, SEL))objc_msgSend)(context, @selector(sni));
        if ([value isKindOfClass:NSString.class] && [value length] > 0)
            return value;
    }
    return nil;
}

static BOOL CVE114015InfoMatchesHost(CVE114015UpstreamInfo *info,
    NSString *serverName)
{
    if (info == nil || serverName.length == 0)
        return NO;
    if (info.consumed
        || [info.serverName caseInsensitiveCompare:serverName] != NSOrderedSame)
        return NO;
    return [CVE114015TLSServerCore chain:info.certificateChain
                            matchesHost:serverName];
}

static BOOL CVE114015ShouldSkipObject(id object)
{
    static NSSet<NSString *> *skippedClasses;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        skippedClasses = [NSSet setWithArray:@[
            @"NSString", @"NSMutableString", @"NSNumber",
            @"NSDecimalNumber", @"NSData", @"NSMutableData", @"NSDate",
            @"NSURL", @"NSError", @"NSIndexSet", @"NSNotification",
            @"NSUserDefaults", @"NSBundle", @"NSProcessInfo"
        ]];
    });
    for (Class cls = object_getClass(object); cls != Nil;
         cls = class_getSuperclass(cls)) {
        if ([skippedClasses containsObject:NSStringFromClass(cls)])
            return YES;
    }
    return NO;
}

static void CVE114015EnqueueObject(id object, NSUInteger depth,
    NSMutableArray *queue, NSMutableArray<NSNumber *> *depths,
    NSMutableSet<NSValue *> *visited)
{
    if (object == nil || object_isClass(object)
        || [visited count] >= 512)
        return;
    NSValue *pointer = [NSValue valueWithPointer:
        (__bridge const void *)object];
    if ([visited containsObject:pointer])
        return;
    [visited addObject:pointer];
    [queue addObject:object];
    [depths addObject:@(depth)];
}

static CVE114015UpstreamInfo *CVE114015FindUpstreamInfo(id start,
    NSString *serverName)
{
    NSMutableArray *queue = [NSMutableArray array];
    NSMutableArray<NSNumber *> *depths = [NSMutableArray array];
    NSMutableSet<NSValue *> *visited = [NSMutableSet set];
    CVE114015EnqueueObject(start, 0, queue, depths, visited);

    for (NSUInteger cursor = 0; cursor < queue.count; cursor++) {
        @autoreleasepool {
            id object = queue[cursor];
            NSUInteger depth = depths[cursor].unsignedIntegerValue;

            if ([object isKindOfClass:NSArray.class]) {
                if (depth >= 7)
                    continue;
                NSArray *array = object;
                NSUInteger count = MIN(array.count,
                    static_cast<NSUInteger>(64));
                for (NSUInteger index = 0; index < count; index++) {
                    CVE114015EnqueueObject(array[index], depth + 1,
                        queue, depths, visited);
                }
                continue;
            }
            if ([object isKindOfClass:NSDictionary.class]) {
                if (depth >= 7)
                    continue;
                NSDictionary *dictionary = object;
                NSUInteger examined = 0;
                for (id value in dictionary.allValues) {
                    if (examined++ >= 64)
                        break;
                    CVE114015EnqueueObject(value, depth + 1,
                        queue, depths, visited);
                }
                continue;
            }
            if ([object isKindOfClass:NSSet.class]) {
                if (depth >= 7)
                    continue;
                NSUInteger examined = 0;
                for (id value in object) {
                    if (examined++ >= 64)
                        break;
                    CVE114015EnqueueObject(value, depth + 1,
                        queue, depths, visited);
                }
                continue;
            }
            if (CVE114015ShouldSkipObject(object))
                continue;
            CVE114015UpstreamInfo *info =
                objc_getAssociatedObject(object, &gUpstreamInfoKey);
            if (info != nil
                && CVE114015InfoMatchesHost(info, serverName))
                return info;
            if (depth >= 7)
                continue;

            for (Class cls = object_getClass(object); cls != Nil
                 && cls != NSObject.class; cls = class_getSuperclass(cls)) {
                unsigned int count = 0;
                Ivar *ivars = class_copyIvarList(cls, &count);
                for (unsigned int index = 0; index < count; index++) {
                    const char *type = ivar_getTypeEncoding(ivars[index]);
                    if (type == NULL || type[0] != '@' || type[1] == '?')
                        continue;
                    id value = nil;
                    @try {
                        value = object_getIvar(object, ivars[index]);
                    } @catch (__unused NSException *exception) {
                        value = nil;
                    }
                    CVE114015EnqueueObject(value, depth + 1,
                        queue, depths, visited);
                }
                free(ivars);
            }
        }
    }
    return nil;
}

static CVE114015UpstreamInfo *CVE114015TakeQueuedInfo(NSString *serverName)
{
    CVE114015UpstreamInfo *match = nil;
    NSString *queueKey = serverName.lowercaseString;
    NSDate *cutoff = [NSDate dateWithTimeIntervalSinceNow:-30.0];
    @synchronized(gPendingByHost) {
        NSMutableArray *queue = gPendingByHost[queueKey];
        NSIndexSet *expired = [queue indexesOfObjectsPassingTest:
            ^BOOL(CVE114015UpstreamInfo *info, __unused NSUInteger index,
                __unused BOOL *stop) {
                return info.consumed
                    || [info.createdAt compare:cutoff] == NSOrderedAscending;
            }];
        if (expired.count > 0)
            [queue removeObjectsAtIndexes:expired];
        for (CVE114015UpstreamInfo *info in queue) {
            if (CVE114015InfoMatchesHost(info, serverName)) {
                match = info;
                break;
            }
        }
        if (match != nil) {
            match.consumed = YES;
            [queue removeObject:match];
        }
        if (queue.count == 0)
            [gPendingByHost removeObjectForKey:queueKey];
    }
    return match;
}

static void CVE114015IngressStartServerTLS(id self, SEL command, id name,
    BOOL enableH2)
{
    if (!CVE114015ModeEnabledAndSupported()) {
        if (gLNMitmIngressStartServerOriginal != NULL) {
            ((void (*)(id, SEL, id, BOOL))gLNMitmIngressStartServerOriginal)(
                self, command, name, enableH2);
        }
        return;
    }

    CVE114015UpstreamInfo *info = nil;
    NSString *serverName = CVE114015ChannelServerName(self, name);
    BOOL valid = NO;
    NSString *via = @"none";
    if (serverName.length > 0) {
        info = objc_getAssociatedObject(self, &gUpstreamInfoKey);
        if (info != nil && CVE114015InfoMatchesHost(info, serverName)) {
            info.consumed = YES;
            valid = YES;
            via = @"object";
        } else {
            info = nil;
        }
    }

    if (!valid) {
        id context = CVE114015SendObject(self, NSSelectorFromString(
            @"context"));
        NSString *contextHost = CVE114015SendObject(context,
            NSSelectorFromString(@"host"));
        NSString *contextSni = CVE114015SendObject(context,
            NSSelectorFromString(@"sni"));
        NSInteger contextPort = CVE114015SendInteger(context,
            NSSelectorFromString(@"port"));
        if (serverName.length == 0) {
            serverName = contextSni.length > 0 ? contextSni : contextHost;
        }
        if (serverName.length > 0) {
            NSInteger probePort = contextPort > 0 ? contextPort : 443;
            id originalConnection = CVE114015OriginalConnectionForChannel(
                self);
            id transport = (__bridge id)CVE114015ReadObjectIvar(self,
                "_transport");
            id originalRemote = CVE114015SendObject(transport,
                NSSelectorFromString(@"delegate"));
            id proxy = CVE114015SendObject(originalConnection,
                NSSelectorFromString(@"currentProxy"));
            NSInteger proxyType = CVE114015SendInteger(proxy,
                NSSelectorFromString(@"proxyType"));
            NSInteger originalConnType = CVE114015SendInteger(
                originalConnection, NSSelectorFromString(@"connType"));
            BOOL originalFromMitm = CVE114015SendBool(originalConnection,
                NSSelectorFromString(@"fromMitmIngress"));
            BOOL originalUsesChain = CVE114015SendBool(originalConnection,
                NSSelectorFromString(@"usesProxyChain"));
            CVE114015Log(@"ingress probe start host=%@ port=%ld "
                "proxyType=%ld connType=0x%lx fromMitm=%d usesChain=%d "
                "conn=%@", serverName, (long)probePort, (long)proxyType,
                (unsigned long)originalConnType, originalFromMitm,
                originalUsesChain, originalConnection != nil
                    ? NSStringFromClass(object_getClass(originalConnection))
                    : @"<missing>");

            NSString *failure = nil;
            CFAbsoluteTime started = CFAbsoluteTimeGetCurrent();
            CVE114015ProbeContext *probe = CVE114015StartUpstreamProbe(
                serverName, probePort, originalConnection, originalRemote,
                &failure);
            if (probe != nil) {
                long waitResult = dispatch_semaphore_wait(probe.semaphore,
                    dispatch_time(DISPATCH_TIME_NOW,
                        (int64_t)(8 * NSEC_PER_SEC)));
                if (waitResult != 0) {
                    failure = @"probe-timeout";
                    CVE114015FinishProbe(probe, nil, NO, failure);
                }
                NSArray<NSData *> *probedChain = nil;
                BOOL probedH2 = NO;
                @synchronized(probe) {
                    if (failure == nil && probe.success
                        && [CVE114015TLSServerCore chain:probe.chain
                                              matchesHost:serverName]) {
                        probedChain = probe.chain;
                        probedH2 = probe.hasH2;
                    } else if (failure == nil) {
                        failure = probe.failure ?: @"probe-failed";
                    }
                }
                if (probedChain.count > 0) {
                    CVE114015UpstreamInfo *probed =
                        [[CVE114015UpstreamInfo alloc] init];
                    probed.certificateChain = probedChain;
                    probed.serverName = serverName;
                    probed.hasH2 = probedH2;
                    probed.createdAt = [NSDate date];
                    info = probed;
                    valid = YES;
                    via = @"probe";
                    objc_setAssociatedObject(self, &gUpstreamInfoKey, info,
                        OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                }
                CVE114015Log(@"ingress probe %s host=%@ certs=%lu "
                    "h2=%d elapsed=%.2fs failure=%@",
                    valid ? "ready" : "failed", serverName,
                    (unsigned long)(valid
                        ? info.certificateChain.count : 0),
                    (int)(valid ? info.hasH2 : NO),
                    CFAbsoluteTimeGetCurrent() - started,
                    failure ?: @"<none>");
                CVE114015DisposeProbe(probe);
            } else {
                CVE114015Log(@"ingress probe failed host=%@ failure=%@",
                    serverName, failure ?: @"probe-start");
            }
        }
    }

    CVE114015PendingServer previous = gPendingServer;
    gPendingServer.active = YES;
    gPendingServer.valid = valid;
    gPendingServer.enableH2 = enableH2;
    gPendingServer.info = valid
        ? (__bridge_retained void *)info : NULL;
    @try {
        if (gLNMitmIngressStartServerOriginal != NULL) {
            ((void (*)(id, SEL, id, BOOL))gLNMitmIngressStartServerOriginal)(
                self, command, name, enableH2);
        }
    } @finally {
        if (gPendingServer.info != NULL)
            CFRelease(gPendingServer.info);
        gPendingServer = previous;
    }

    CVE114015Log(@"ingress host=%@ chain=%s via=%@ h2=%d",
        serverName ?: @"<missing>", valid ? "ready" : "unavailable",
        via, enableH2);
}

static id CVE114015TLSServerInit(id self, SEL command, id name, BOOL enableH2)
{
    if (!gPendingServer.active) {
        if (CVE114015ModeEnabledAndSupported())
            return nil;
        return gLNMitmTLSServerInitOriginal != NULL
            ? ((id (*)(id, SEL, id, BOOL))gLNMitmTLSServerInitOriginal)(
                  self, command, name, enableH2)
            : nil;
    }
    if (!gPendingServer.valid || gPendingServer.info == NULL)
        return nil;

    CVE114015UpstreamInfo *info = (__bridge CVE114015UpstreamInfo *)
        gPendingServer.info;
    self = [self init];
    if (self == nil)
        return nil;
    NSString *serverName = [name isKindOfClass:NSString.class]
        ? name : info.serverName;
    CVE114015TLSServerCore *core = [[CVE114015TLSServerCore alloc]
        initWithServerName:serverName
        enableH2:enableH2
        realChain:info.certificateChain];
    if (core == nil)
        return nil;
    objc_setAssociatedObject(self, &gServerCoreKey, core,
        OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    return self;
}

static NSUInteger CVE114015PendingInput(id self, SEL command)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil)
        return core.pendingInput;
    return gLNMitmTLSServerPendingInputOriginal != NULL
        ? ((NSUInteger (*)(id, SEL))gLNMitmTLSServerPendingInputOriginal)(
              self, command)
        : 0;
}

static NSUInteger CVE114015PendingOutput(id self, SEL command)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil)
        return core.pendingOutput;
    return gLNMitmTLSServerPendingOutputOriginal != NULL
        ? ((NSUInteger (*)(id, SEL))gLNMitmTLSServerPendingOutputOriginal)(
              self, command)
        : 0;
}

static void CVE114015ServerFail(id self, SEL command, int code,
    NSString *message)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil) {
        [core failWithCode:code message:message ?: @"TLS failure"];
        return;
    }
    if (gLNMitmTLSServerFailOriginal != NULL) {
        ((void (*)(id, SEL, int, NSString *))
            gLNMitmTLSServerFailOriginal)(self, command, code, message);
    }
}

static void CVE114015ServerReceive(id self, SEL command, NSData *data)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil) {
        [core receiveCiphertext:data];
        return;
    }
    if (gLNMitmTLSServerReceiveOriginal != NULL) {
        ((void (*)(id, SEL, NSData *))gLNMitmTLSServerReceiveOriginal)(
            self, command, data);
    }
}

static void CVE114015ServerHandshake(id self, SEL command)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil) {
        [core handshake];
        return;
    }
    if (gLNMitmTLSServerHandshakeOriginal != NULL) {
        ((void (*)(id, SEL))gLNMitmTLSServerHandshakeOriginal)(
            self, command);
    }
}

static NSData *CVE114015ServerTakeCiphertext(id self, SEL command)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil)
        return [core takeCiphertext];
    return gLNMitmTLSServerTakeOriginal != NULL
        ? ((NSData *(*)(id, SEL))gLNMitmTLSServerTakeOriginal)(
              self, command)
        : nil;
}

static NSData *CVE114015ServerRead(id self, SEL command, NSUInteger length)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil)
        return [core readUpTo:length];
    return gLNMitmTLSServerReadOriginal != NULL
        ? ((NSData *(*)(id, SEL, NSUInteger))gLNMitmTLSServerReadOriginal)(
              self, command, length)
        : nil;
}

static NSUInteger CVE114015ServerWrite(id self, SEL command,
    const void *bytes, NSUInteger length)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil)
        return [core writeBytes:bytes length:length];
    return gLNMitmTLSServerWriteOriginal != NULL
        ? ((NSUInteger (*)(id, SEL, const void *, NSUInteger))
              gLNMitmTLSServerWriteOriginal)(self, command, bytes, length)
        : 0;
}

static void CVE114015ServerShutdown(id self, SEL command)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil) {
        [core shutdown];
        return;
    }
    if (gLNMitmTLSServerShutdownOriginal != NULL) {
        ((void (*)(id, SEL))gLNMitmTLSServerShutdownOriginal)(
            self, command);
    }
}

static BOOL CVE114015ServerReady(id self, SEL command)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil)
        return core.ready;
    return gLNMitmTLSServerReadyOriginal != NULL
        ? ((BOOL (*)(id, SEL))gLNMitmTLSServerReadyOriginal)(
              self, command)
        : NO;
}

static BOOL CVE114015ServerClosed(id self, SEL command)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil)
        return core.closed;
    return gLNMitmTLSServerClosedOriginal != NULL
        ? ((BOOL (*)(id, SEL))gLNMitmTLSServerClosedOriginal)(
              self, command)
        : NO;
}

static NSError *CVE114015ServerError(id self, SEL command)
{
    CVE114015TLSServerCore *core =
        objc_getAssociatedObject(self, &gServerCoreKey);
    if (core != nil)
        return core.error;
    return gLNMitmTLSServerErrorOriginal != NULL
        ? ((NSError *(*)(id, SEL))gLNMitmTLSServerErrorOriginal)(
              self, command)
        : nil;
}

__attribute__((constructor))
static void CVE114015InstallTunnelHooks(void)
{
    @autoreleasepool {
        gPendingByHost = [NSMutableDictionary dictionary];
        Class tlsClient = NSClassFromString(@"LNMitmTLSClient");
        if (tlsClient != nil) {
            gLNMitmTLSClientHandshakeOriginal =
                CVE114015ReplaceMethod(tlsClient, @selector(handshake),
                    (IMP)CVE114015TLSClientHandshake);
        }

        Class ingress = NSClassFromString(@"LNMitmIngressChannel");
        if (ingress != nil) {
            gLNMitmIngressStartServerOriginal =
                CVE114015ReplaceMethod(ingress,
                    @selector(ln_startServerTLS:enableH2:),
                    (IMP)CVE114015IngressStartServerTLS);
        }

        Class proxy = NSClassFromString(@"LNMitmProxyRemoteSocket");
        if (proxy != nil) {
            gLNMitmProxyDidGetPeerCertOriginal =
                CVE114015ReplaceMethod(proxy,
                    @selector(socket:didGetPeerCert:alpnHasH2:),
                    (IMP)CVE114015ProxySocketDidGetPeerCert);
            gLNMitmProxyDidDisconnectOriginal =
                CVE114015ReplaceMethod(proxy,
                    @selector(didDisconnectWith:error:),
                    (IMP)CVE114015ProxySocketDidDisconnect);
        }
        gProxyPeerHookInstalled =
            gLNMitmProxyDidGetPeerCertOriginal != NULL;

        Class server = NSClassFromString(@"LNMitmTLSServer");
        if (server != nil) {
            gLNMitmTLSServerInitOriginal =
                CVE114015ReplaceMethod(server,
                    @selector(initWithName:enableH2:),
                    (IMP)CVE114015TLSServerInit);
            gLNMitmTLSServerPendingInputOriginal =
                CVE114015ReplaceMethod(server, @selector(pendingInput),
                    (IMP)CVE114015PendingInput);
            gLNMitmTLSServerPendingOutputOriginal =
                CVE114015ReplaceMethod(server, @selector(pendingOutput),
                    (IMP)CVE114015PendingOutput);
            gLNMitmTLSServerFailOriginal = CVE114015ReplaceMethod(server,
                @selector(failWithCode:message:),
                (IMP)CVE114015ServerFail);
            gLNMitmTLSServerReceiveOriginal = CVE114015ReplaceMethod(server,
                @selector(receiveCiphertext:),
                (IMP)CVE114015ServerReceive);
            gLNMitmTLSServerHandshakeOriginal =
                CVE114015ReplaceMethod(server, @selector(handshake),
                    (IMP)CVE114015ServerHandshake);
            gLNMitmTLSServerTakeOriginal = CVE114015ReplaceMethod(server,
                @selector(takeCiphertext),
                (IMP)CVE114015ServerTakeCiphertext);
            gLNMitmTLSServerReadOriginal = CVE114015ReplaceMethod(server,
                @selector(readUpTo:), (IMP)CVE114015ServerRead);
            gLNMitmTLSServerWriteOriginal = CVE114015ReplaceMethod(server,
                @selector(writeBytes:length:),
                (IMP)CVE114015ServerWrite);
            gLNMitmTLSServerShutdownOriginal =
                CVE114015ReplaceMethod(server, @selector(shutdown),
                    (IMP)CVE114015ServerShutdown);
            gLNMitmTLSServerReadyOriginal = CVE114015ReplaceMethod(server,
                @selector(ready), (IMP)CVE114015ServerReady);
            gLNMitmTLSServerClosedOriginal = CVE114015ReplaceMethod(server,
                @selector(closed), (IMP)CVE114015ServerClosed);
            gLNMitmTLSServerErrorOriginal = CVE114015ReplaceMethod(server,
                @selector(error), (IMP)CVE114015ServerError);
        }
        gProxyPeerCapturedAt = [NSMutableDictionary dictionary];
        CVE114015Log(@"tunnel hooks installed client=%d proxy=%d ingress=%d server=%d",
            tlsClient != nil, gProxyPeerHookInstalled, ingress != nil,
            server != nil);
    }
}
