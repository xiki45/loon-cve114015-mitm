#import "CVE114015Common.h"

#import <objc/runtime.h>

static IMP gLoadMITMOriginal;
static IMP gReloadMITMOriginal;
static IMP gCertificateAvailableOriginal;
static IMP gSetCertificateAvailableOriginal;
static IMP gNotifyCertificateErrorOriginal;

static BOOL CVE114015LoadMITM(id self, SEL command, id configName, id domains)
{
    BOOL result = NO;

    if (gLoadMITMOriginal != NULL) {
        result = ((BOOL (*)(id, SEL, id, id))gLoadMITMOriginal)(
            self, command, configName, domains);
    }
    if (!CVE114015ModeEnabledAndSupported())
        return result;

    if (gSetCertificateAvailableOriginal != NULL) {
        ((void (*)(id, SEL, BOOL))gSetCertificateAvailableOriginal)(
            self, @selector(setMitmCertificateAvailable:), YES);
    }
    return YES;
}

static void CVE114015ReloadMITM(id self, SEL command)
{
    if (CVE114015ModeEnabledAndSupported())
        return;
    if (gReloadMITMOriginal != NULL) {
        ((void (*)(id, SEL))gReloadMITMOriginal)(self, command);
    }
}

static BOOL CVE114015CertificateAvailable(id self, SEL command)
{
    if (CVE114015ModeEnabledAndSupported())
        return YES;
    if (gCertificateAvailableOriginal != NULL) {
        return ((BOOL (*)(id, SEL))gCertificateAvailableOriginal)(
            self, command);
    }
    return NO;
}

static void CVE114015SetCertificateAvailable(id self, SEL command,
    BOOL available)
{
    if (CVE114015ModeEnabledAndSupported())
        available = YES;
    if (gSetCertificateAvailableOriginal != NULL) {
        ((void (*)(id, SEL, BOOL))gSetCertificateAvailableOriginal)(
            self, command, available);
    }
}

static void CVE114015NotifyCertificateError(id self, SEL command)
{
    if (CVE114015ModeEnabledAndSupported())
        return;
    if (gNotifyCertificateErrorOriginal != NULL) {
        ((void (*)(id, SEL))gNotifyCertificateErrorOriginal)(
            self, command);
    }
}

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

__attribute__((constructor))
static void CVE114015InstallCertificateHooks(void)
{
    Class cls = NSClassFromString(@"Decare");
    if (cls == nil)
        return;

    gLoadMITMOriginal = CVE114015ReplaceMethod(cls,
        @selector(loadMITMCertificateIfNeededForConfigFileName:domains:),
        (IMP)CVE114015LoadMITM);
    gReloadMITMOriginal = CVE114015ReplaceMethod(cls,
        @selector(reloadMITMCert), (IMP)CVE114015ReloadMITM);
    gCertificateAvailableOriginal = CVE114015ReplaceMethod(cls,
        @selector(mitmCertificateAvailable),
        (IMP)CVE114015CertificateAvailable);
    gSetCertificateAvailableOriginal = CVE114015ReplaceMethod(cls,
        @selector(setMitmCertificateAvailable:),
        (IMP)CVE114015SetCertificateAvailable);
    gNotifyCertificateErrorOriginal = CVE114015ReplaceMethod(cls,
        @selector(notifyMITMCertificateErrorIfNeeded),
        (IMP)CVE114015NotifyCertificateError);
}
