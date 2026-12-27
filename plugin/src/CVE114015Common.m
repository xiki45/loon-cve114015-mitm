#import "CVE114015Common.h"

#import <objc/message.h>
#import <objc/runtime.h>

#include <stdarg.h>

NSString * const CVE114015EnabledKey = @"CVE114015MitmEnabled";
NSString * const CVE114015ChangedNotification = @"com.ruikq.decar.cve114015.changed";
NSString * const CVE114015AppGroup = @"group.com.ruikq.decar";

static BOOL CVE114015VersionIsBefore(NSOperatingSystemVersion version,
    NSInteger major, NSInteger minor, NSInteger patch)
{
    if (version.majorVersion != major)
        return version.majorVersion < major;
    if (version.minorVersion != minor)
        return version.minorVersion < minor;
    return version.patchVersion < patch;
}

BOOL CVE114015IsVulnerableSystemVersion(NSOperatingSystemVersion version)
{
    switch (version.majorVersion) {
    case 15:
    case 16:
        return version.majorVersion > 0;
    case 17:
        return CVE114015VersionIsBefore(version, 17, 7, 12);
    case 18:
        return CVE114015VersionIsBefore(version, 18, 7, 13);
    case 26:
        return CVE114015VersionIsBefore(version, 26, 7, 5);
    case 27:
        return CVE114015VersionIsBefore(version, 27, 3, 1);
    default:
        return NO;
    }
}

BOOL CVE114015IsVulnerableSystem(void)
{
    return CVE114015IsVulnerableSystemVersion(
        NSProcessInfo.processInfo.operatingSystemVersion);
}

static NSUserDefaults *CVE114015Defaults(void)
{
    NSUserDefaults *defaults =
        [[NSUserDefaults alloc] initWithSuiteName:CVE114015AppGroup];
    return defaults ?: NSUserDefaults.standardUserDefaults;
}

BOOL CVE114015ModeEnabled(void)
{
    return [CVE114015Defaults() boolForKey:CVE114015EnabledKey];
}

BOOL CVE114015ModeEnabledAndSupported(void)
{
    return CVE114015ModeEnabled() && CVE114015IsVulnerableSystem();
}

void CVE114015SetModeEnabled(BOOL enabled)
{
    NSUserDefaults *defaults = CVE114015Defaults();
    [defaults setBool:enabled forKey:CVE114015EnabledKey];
    [defaults synchronize];
}

void CVE114015PostChangedNotification(void)
{
    CFNotificationCenterPostNotification(
        CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge CFNotificationName)CVE114015ChangedNotification,
        NULL, NULL, true);
}

void CVE114015Log(NSString *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    NSString *message = [[NSString alloc] initWithFormat:format
        arguments:arguments];
    va_end(arguments);
    if (message == nil)
        return;

    NSLog(@"[CVE114015] %@", message);
    Class loggerClass = NSClassFromString(@"DDLog");
    SEL selector = NSSelectorFromString(
        @"log:level:flag:context:file:function:line:tag:format:");
    if (loggerClass == nil || ![loggerClass respondsToSelector:selector])
        return;
    typedef void (*LogFunction)(id, SEL, BOOL, NSUInteger, NSUInteger,
        NSInteger, const char *, const char *, NSUInteger, id, NSString *, ...);
    ((LogFunction)objc_msgSend)(loggerClass, selector, NO, 3, 2, 0,
        "CVE114015", "CVE114015", 0, nil, @"%@", message);
}
