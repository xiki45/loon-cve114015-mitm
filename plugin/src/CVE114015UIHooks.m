#import "CVE114015Common.h"

#import <UIKit/UIKit.h>
#import <objc/runtime.h>

static const void *CVE114015ButtonKey = &CVE114015ButtonKey;
static IMP gViewDidAppearOriginal;

@interface CVE114015UIAction : NSObject
+ (instancetype)sharedAction;
- (void)showForViewController:(UIViewController *)viewController;
@end

@interface CVE114015UIBinding : NSObject
@property(nonatomic, weak) UIViewController *viewController;
- (void)show:(id)sender;
@end

@implementation CVE114015UIAction

+ (instancetype)sharedAction
{
    static CVE114015UIAction *action;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        action = [[CVE114015UIAction alloc] init];
    });
    return action;
}

- (void)showForViewController:(UIViewController *)viewController
{
    BOOL vulnerable = CVE114015IsVulnerableSystem();
    BOOL enabled = CVE114015ModeEnabled() && vulnerable;
    NSOperatingSystemVersion version =
        NSProcessInfo.processInfo.operatingSystemVersion;
    NSString *status = !vulnerable
        ? @"当前系统版本不在未修复版本范围内，CVE 模式不可启用。"
        : enabled
            ? @"当前状态：已开启。每次新建的匹配 HTTPS 连接将使用畸形叶证书和上游真实证书链。"
            : @"当前状态：已关闭。Loon 原有 MITM 和代理行为保持不变。";
    NSString *message = [NSString stringWithFormat:
        @"%@\n\n系统版本：%ld.%ld.%ld\n"
         "使用前需在当前页面开启 Loon MITM，并配置要处理的主机名。\n"
         "此模式不要求安装 Loon 根证书，只处理未修复系统上的 TCP TLS 1.2/1.3；QUIC 保持原状。",
        status, (long)version.majorVersion, (long)version.minorVersion,
        (long)version.patchVersion];
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"CVE-2026-114015 MITM"
                         message:message
                  preferredStyle:UIAlertControllerStyleAlert];
    if (vulnerable) {
        NSString *toggleTitle = enabled ? @"关闭 CVE 模式" : @"开启 CVE 模式";
        [alert addAction:[UIAlertAction actionWithTitle:toggleTitle
            style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
                CVE114015SetModeEnabled(!enabled);
                CVE114015PostChangedNotification();
            }]];
    }
    [alert addAction:[UIAlertAction actionWithTitle:@"取消"
        style:UIAlertActionStyleCancel handler:nil]];
    [viewController presentViewController:alert animated:YES completion:nil];
}

@end

@implementation CVE114015UIBinding

- (void)show:(__unused id)sender
{
    if (self.viewController != nil) {
        [CVE114015UIAction.sharedAction
            showForViewController:self.viewController];
    }
}

@end

static void CVE114015InstallBarButton(UIViewController *viewController)
{
    NSString *className = NSStringFromClass(viewController.class);
    if (![className containsString:@"MitmConfigVC"])
        return;
    if (objc_getAssociatedObject(viewController, CVE114015ButtonKey) != nil)
        return;

    CVE114015UIBinding *binding = [[CVE114015UIBinding alloc] init];
    binding.viewController = viewController;
    UIBarButtonItem *item = [[UIBarButtonItem alloc]
        initWithTitle:@"CVE MITM"
                style:UIBarButtonItemStylePlain
               target:binding
               action:@selector(show:)];
    item.accessibilityIdentifier = @"cve114015_mitm_button";
    objc_setAssociatedObject(item, CVE114015ButtonKey, binding,
        OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(viewController, CVE114015ButtonKey, item,
        OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    UINavigationItem *navigationItem = viewController.navigationItem;
    NSMutableArray<UIBarButtonItem *> *items =
        [NSMutableArray arrayWithArray:navigationItem.rightBarButtonItems ?: @[]];
    [items insertObject:item atIndex:0];
    navigationItem.rightBarButtonItems = items;
}

static void CVE114015ViewDidAppear(UIViewController *self, SEL command,
    BOOL animated)
{
    if (gViewDidAppearOriginal != NULL) {
        ((void (*)(id, SEL, BOOL))gViewDidAppearOriginal)(
            self, command, animated);
    }
    CVE114015InstallBarButton(self);
}

__attribute__((constructor))
static void CVE114015InstallUIHooks(void)
{
    Class cls = NSClassFromString(@"UIViewController");
    Method method = class_getInstanceMethod(cls, @selector(viewDidAppear:));
    if (method == NULL)
        return;
    gViewDidAppearOriginal = method_getImplementation(method);
    class_replaceMethod(cls, @selector(viewDidAppear:),
        (IMP)CVE114015ViewDidAppear, method_getTypeEncoding(method));
}
