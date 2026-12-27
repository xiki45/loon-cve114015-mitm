#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface CVE114015TLSServerCore : NSObject

@property(nonatomic, readonly, getter=isReady) BOOL ready;
@property(nonatomic, readonly, getter=isClosed) BOOL closed;
@property(nonatomic, readonly) NSError * _Nullable error;
@property(nonatomic, readonly) NSUInteger pendingInput;
@property(nonatomic, readonly) NSUInteger pendingOutput;

+ (BOOL)chain:(NSArray<NSData *> *)chain matchesHost:(NSString *)host;

- (nullable instancetype)initWithServerName:(NSString *)serverName
                                   enableH2:(BOOL)enableH2
                                  realChain:(NSArray<NSData *> *)realChain;
- (void)receiveCiphertext:(NSData *)data;
- (void)handshake;
- (nullable NSData *)takeCiphertext;
- (nullable NSData *)readUpTo:(NSUInteger)length;
- (NSUInteger)writeBytes:(const void *)bytes length:(NSUInteger)length;
- (void)shutdown;
- (void)failWithCode:(NSInteger)code message:(NSString *)message;

@end

NS_ASSUME_NONNULL_END
