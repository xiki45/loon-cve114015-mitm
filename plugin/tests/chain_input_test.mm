#include "../src/CVE114015TunnelHooks.mm"

#include <stdio.h>

@interface CVE114015FakeDCTLS : NSObject {
@public
    NSString *_tlsSNI;
}
@end

@implementation CVE114015FakeDCTLS
@end

@interface CVE114015FakeGCDSocket : NSObject {
@public
    CVE114015FakeDCTLS *_dctls;
    void *ssl_connect;
}
@end

@implementation CVE114015FakeGCDSocket
@end

@interface CVE114015FakeSocket : NSObject {
@public
    CVE114015FakeGCDSocket *_socket;
    NSString *_host;
}
@end

@implementation CVE114015FakeSocket
@end

@interface CVE114015FakeTLSClient : NSObject {
@public
    void *_ssl;
    NSString *_serverName;
}
@end

@implementation CVE114015FakeTLSClient
@end

@interface CVE114015FakeRawSocket : NSObject {
@public
    CVE114015FakeTLSClient *_tls;
}
@end

@implementation CVE114015FakeRawSocket
@end

int main(void)
{
    @autoreleasepool {
        int sslMarker = 1;
        CVE114015FakeDCTLS *dctls = [[CVE114015FakeDCTLS alloc] init];
        dctls->_tlsSNI = @"ip.sb";
        CVE114015FakeGCDSocket *gcd = [[CVE114015FakeGCDSocket alloc] init];
        gcd->_dctls = dctls;
        gcd->ssl_connect = &sslMarker;
        CVE114015FakeSocket *socket = [[CVE114015FakeSocket alloc] init];
        socket->_socket = gcd;
        socket->_host = @"wrong.example";

        NSString *serverName = nil;
        void *ssl = CVE114015SSLFromSocket(socket, &serverName);
        if (ssl != &sslMarker || ![serverName isEqualToString:@"ip.sb"]) {
            fprintf(stderr, "FAIL ssl=%p name=%s\n",
                ssl, serverName.UTF8String);
            return 1;
        }

        gcd->_dctls = nil;
        socket->_host = @"example.com";
        serverName = nil;
        ssl = CVE114015SSLFromSocket(socket, &serverName);
        if (ssl != &sslMarker
            || ![serverName isEqualToString:@"example.com"]) {
            fprintf(stderr, "FAIL fallback ssl=%p name=%s\n",
                ssl, serverName.UTF8String);
            return 1;
        }

        int rawSSLMarker = 2;
        CVE114015FakeTLSClient *tlsClient =
            [[CVE114015FakeTLSClient alloc] init];
        tlsClient->_ssl = &rawSSLMarker;
        tlsClient->_serverName = @"raw.example";
        CVE114015FakeRawSocket *raw = [[CVE114015FakeRawSocket alloc] init];
        raw->_tls = tlsClient;
        serverName = nil;
        ssl = CVE114015SSLFromSocket(raw, &serverName);
        if (ssl != &rawSSLMarker
            || ![serverName isEqualToString:@"raw.example"]) {
            fprintf(stderr, "FAIL raw ssl=%p name=%s\n",
                ssl, serverName.UTF8String);
            return 1;
        }
        printf("PASS ssl=proxy-peer sni=ip.sb fallback=example.com "
            "raw-ssl=1\n");
    }
    return 0;
}
