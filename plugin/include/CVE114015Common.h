#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString * const CVE114015EnabledKey;
FOUNDATION_EXPORT NSString * const CVE114015ChangedNotification;
FOUNDATION_EXPORT NSString * const CVE114015AppGroup;

#ifdef __cplusplus
extern "C" {
#endif

BOOL CVE114015IsVulnerableSystemVersion(NSOperatingSystemVersion version);
BOOL CVE114015IsVulnerableSystem(void);
BOOL CVE114015ModeEnabled(void);
BOOL CVE114015ModeEnabledAndSupported(void);
void CVE114015SetModeEnabled(BOOL enabled);
void CVE114015PostChangedNotification(void);
void CVE114015Log(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END
