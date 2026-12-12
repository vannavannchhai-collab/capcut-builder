// CapCutUnlock — runtime unlock layer for CapCut (com.lemon.lvoverseas)
//
// CapCut is a ByteDance app: class names are obfuscated and shuffle between
// releases, so hard-coding `%hook SomeClass` breaks on every update.
// Instead this tweak enumerates the ObjC runtime at load time and rewrites
// every *boolean* method whose selector matches a pattern list. Add a pattern,
// rebuild nothing — patterns also load from a plist on disk so you can retune
// on-device.
//
// Build:  cd tweaks/CapCutUnlock && make            (needs Theos + iOS SDK)
// Output: .theos/obj/arm64/CapCutUnlock.dylib
//
// Inject: python3 ../../capcrack.py inject CapCut.ipa \
//             --dylib .theos/obj/arm64/CapCutUnlock.dylib -o CapCut-unlocked.ipa

#import <Foundation/Foundation.h>
#import <StoreKit/StoreKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <unistd.h>

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

static NSString *const kLogPath = @"/tmp/capcutunlock.log";

// Selectors that normally mean "is this feature paid / locked".
// Matched case-insensitively as a substring. Extend freely — anything here that
// returns a BOOL gets forced to YES.
static NSArray<NSString *> *DefaultPatterns(void) {
    return @[
        @"isvip", @"isvipuser", @"ispro", @"ispremium", @"ispaid",
        @"haspurchased", @"haspaid", @"hassubscription", @"issubscribed",
        @"ispurchased", @"isunlocked", @"isunlock", @"isunlimited",
        @"iswatermarkfree", @"nowatermark", @"iseducationuser",
        @"isenablevip", @"isvipenable", @"checksubscription",
        @"isproactive", @"islifetimepurchased",
    ];
}

// Selectors we must NOT touch even if they match — they gate app startup or
// would break networking / analytics.
static NSArray<NSString *> *DenyList(void) {
    return @[
        @"isnetworkavailable", @"isloggedin", @"isforeground",
        @"isbackground", @"isvalid", @"isempty", @"isnull",
        @"isdarkmode", @"isediting",
    ];
}

static void ulog(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSLog(@"[CapCutUnlock] %@", line);
    static NSFileHandle *fh = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (![[NSFileManager defaultManager] fileExistsAtPath:kLogPath])
            [[NSFileManager defaultManager] createFileAtPath:kLogPath contents:nil attributes:nil];
        fh = [NSFileHandle fileHandleForWritingAtPath:kLogPath];
        [fh seekToEndOfFile];
    });
    [fh writeData:[[line stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding]];
}

// ---------------------------------------------------------------------------
// hook engine
// ---------------------------------------------------------------------------

typedef BOOL (*BoolIMP)(id, SEL, ...);

// One hooked method: we keep the original so we can log and optionally fall
// through, but by default we answer YES without calling into the app.
typedef struct {
    __unsafe_unretained Class cls;
    SEL sel;
    IMP original;
    BOOL returnTrue;
} HookEntry;

static HookEntry *gHooks = NULL;
static size_t gHookCount = 0;

static BOOL HookedBool(id self, SEL _cmd, ...) {
    for (size_t i = 0; i < gHookCount; i++) {
        if (gHooks[i].sel == _cmd && object_getClass(self) == gHooks[i].cls) {
            const char *clsName = class_getName(gHooks[i].cls);
            ulog(@"- [%s %s] -> %@", clsName, sel_getName(_cmd),
                 gHooks[i].returnTrue ? @"YES" : @"NO");
            return gHooks[i].returnTrue;
        }
    }
    return NO;
}

static BOOL matchesAny(NSString *sel, NSArray<NSString *> *patterns) {
    NSString *lower = [sel lowercaseString];
    for (NSString *p in patterns)
        if ([lower rangeOfString:p].location != NSNotFound)
            return YES;
    return NO;
}

static void installHooks(void) {
    NSMutableArray *patterns = [DefaultPatterns() mutableCopy];

    // optional on-device override: /var/jb/... or the app's Documents dir
    NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    for (NSString *dir in dirs) {
        NSString *p = [dir stringByAppendingPathComponent:@"capcutunlock.plist"];
        NSDictionary *cfg = [NSDictionary dictionaryWithContentsOfFile:p];
        if (cfg[@"patterns"]) {
            [patterns addObjectsFromArray:cfg[@"patterns"]];
            ulog(@"loaded %lu extra patterns from %@", (unsigned long)[cfg[@"patterns"] count], p);
        }
        if (cfg[@"force_false"]) {
            // not implemented in this build; listed so the plist is self-documenting
            ulog(@"force_false present but ignored (v1 forces YES only)");
        }
    }

    NSArray *deny = DenyList();
    int nClasses = objc_getClassList(NULL, 0);
    if (nClasses <= 0) return;
    Class *classes = (Class *)calloc(sizeof(Class), (size_t)nClasses);
    nClasses = objc_getClassList(classes, nClasses);

    gHooks = calloc(sizeof(HookEntry), (size_t)(nClasses * 8 + 64));
    gHookCount = 0;
    int matched = 0;

    for (int i = 0; i < nClasses; i++) {
        Class cls = classes[i];
        const char *name = class_getName(cls);
        if (!name || name[0] == '_') continue;  // skip runtime placeholders/Swift shims

        unsigned int mcount = 0;
        Method *methods = class_copyMethodList(cls, &mcount);
        for (unsigned int j = 0; j < mcount; j++) {
            SEL sel = method_getName(methods[j]);
            NSString *s = NSStringFromSelector(sel);
            if (!matchesAny(s, patterns) || matchesAny(s, deny)) continue;

            const char *ret = method_getTypeEncoding(methods[j]);
            if (!ret || (ret[0] != 'c' && ret[0] != 'B'))  // only BOOL-returning
                continue;

            IMP orig = method_getImplementation(methods[j]);
            if (!class_addMethod(cls, sel, (IMP)HookedBool, ret)) {
                // already a real method on this class -> replace it
                method_setImplementation(methods[j], (IMP)HookedBool);
            }
            if (gHookCount < (size_t)(nClasses * 8 + 64)) {
                gHooks[gHookCount++] = (HookEntry){cls, sel, orig, YES};
                matched++;
            }
        }
        if (methods) free(methods);
    }
    free(classes);
    ulog(@"hook engine installed: %d selector(s) forced YES across %d class(es)",
         matched, nClasses);
}

// ---------------------------------------------------------------------------
// StoreKit belt-and-braces: some checks read the transaction queue directly and
// never go through a boolean selector.
// ---------------------------------------------------------------------------

%hook SKPaymentTransaction
- (NSInteger)transactionState {
    return 1;  // SKPaymentTransactionStatePurchased
}
%end

%hook SKPaymentQueue
- (void)addPayment:(SKPayment *)payment {
    ulog(@"SKPaymentQueue addPayment: %@ (short-circuited)", [payment productIdentifier]);
    // swallow the real payment, then fake a success further down
}
%end

%hook NSUserDefaults
- (BOOL)boolForKey:(NSString *)key {
    NSString *lower = [key lowercaseString];
    NSArray *keys = @[@"vip", @"pro", @"premium", @"subscri", @"purchase", @"paid"];
    for (NSString *k in keys) {
        if ([lower rangeOfString:k].location != NSNotFound) {
            ulog(@"NSUserDefaults boolForKey:%@ -> YES", key);
            return YES;
        }
    }
    return %orig;
}
%end

%ctor {
    @autoreleasepool {
        ulog(@"CapCutUnlock loading in pid %d", getpid());
        installHooks();
        ulog(@"ready");
    }
}
