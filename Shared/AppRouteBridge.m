#import "AppRouteBridge.h"
#import <objc/runtime.h>
#import <mach/mach.h>
#import <os/proc.h>

@interface NSObject (AppRouteNECompat)
- (nullable NSArray *)copyAppRules;
@end

static id ARE_SafeKVC(id obj, NSString *key) {
    if (!obj || ![obj isKindOfClass:[NSObject class]]) return nil;
    NSString *trimmed = [key stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return nil;
    SEL sel = NSSelectorFromString(trimmed);
    if (![obj respondsToSelector:sel]) return nil;
    @try {
        return [obj valueForKey:trimmed];
    } @catch (__unused NSException *exception) {
        return nil;
    }
}

static id ARE_ObjectIVar(id obj, const char *name) {
    if (!obj) return nil;
    Class cls = object_getClass(obj);
    while (cls) {
        Ivar iv = class_getInstanceVariable(cls, name);
        if (iv) {
            const char *type = ivar_getTypeEncoding(iv);
            if (type && type[0] == '@') {
                @try {
                    return object_getIvar(obj, iv);
                } @catch (__unused NSException *exception) {
                    return nil;
                }
            }
            return nil;
        }
        cls = class_getSuperclass(cls);
    }
    return nil;
}

static id ARE_AnyKey(id obj, NSArray<NSString *> *keys) {
    for (NSString *k in keys) {
        id v = ARE_SafeKVC(obj, k);
        if (v) return v;
    }
    return nil;
}

static NSString *ARE_IdentifierFromRule(id rule) {
    if (!rule) return @"";
    if ([rule isKindOfClass:[NSString class]]) return (NSString *)rule;

    NSArray<NSString *> *stringKeys = @[ @"matchSigningIdentifier", @"signingIdentifier", @"bundleIdentifier", @"bundleId", @"identifier" ];
    for (NSString *k in stringKeys) {
        id v = ARE_SafeKVC(rule, k);
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) {
            return [(NSString *)v stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        }
    }

    const char *ivars[] = { "_matchSigningIdentifier", "_signingIdentifier", "_bundleIdentifier", "_identifier", NULL };
    for (int i = 0; ivars[i] != NULL; i++) {
        id v = ARE_ObjectIVar(rule, ivars[i]);
        if ([v isKindOfClass:[NSString class]] && [(NSString *)v length] > 0) return v;
    }

    id pathVal = ARE_AnyKey(rule, @[ @"matchPath", @"path" ]);
    if (![pathVal isKindOfClass:[NSString class]]) {
        pathVal = ARE_ObjectIVar(rule, "_matchPath");
    }
    if ([pathVal isKindOfClass:[NSString class]]) {
        NSString *p = (NSString *)pathVal;
        NSRange r = [p rangeOfString:@".app" options:NSBackwardsSearch];
        if (r.location != NSNotFound && r.location > 0) {
            NSString *head = [p substringToIndex:r.location];
            return [head lastPathComponent];
        }
    }

    // Fallback: parse `matchSigningIdentifier = xxx` from description text
    NSString *desc = [rule description];
    if ([desc isKindOfClass:[NSString class]]) {
        NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"matchSigningIdentifier\\s*=\\s*([A-Za-z0-9._-]+)" options:0 error:nil];
        NSTextCheckingResult *m = [re firstMatchInString:desc options:0 range:NSMakeRange(0, desc.length)];
        if (m && [m numberOfRanges] >= 2) {
            return [desc substringWithRange:[m rangeAtIndex:1]];
        }
    }
    return @"";
}

/// NetworkExtension exposes appRules / safariDomains as NSSet on some iOS versions and NSArray on others.
static NSArray *ARE_AsArray(id value) {
    if ([value isKindOfClass:[NSArray class]]) return (NSArray *)value;
    if ([value isKindOfClass:[NSSet class]]) return [(NSSet *)value allObjects];
    if ([value isKindOfClass:[NSOrderedSet class]]) return [(NSOrderedSet *)value array];
    return nil;
}

static BOOL ARE_RuleArrayLooksLikeRules(NSArray *arr) {
    if (arr.count == 0) return NO;
    id first = arr.firstObject;
    if (ARE_IdentifierFromRule(first).length > 0) return YES;
    return NO;
}

static NSArray *ARE_RuleArraysFromManager(id manager) {
    if (!manager) return @[];
    NSMutableArray *candidates = [NSMutableArray array];
    if ([manager respondsToSelector:@selector(copyAppRules)]) {
        @try {
            NSArray *copied = [manager copyAppRules];
            NSArray *v = ARE_AsArray(copied);
            if (v && ![candidates containsObject:v]) [candidates addObject:v];
        } @catch (__unused NSException *e) {
        }
    }
    for (NSString *key in @[ @"appRules", @"applicationRules", @"appProxyRules" ]) {
        id v = ARE_AsArray(ARE_SafeKVC(manager, key));
        if (v && ![candidates containsObject:v]) [candidates addObject:v];
    }
    const char *appIvarNames[] = { "_appRules", "_applicationRules", "_appProxyRules", NULL };
    for (int idx = 0; appIvarNames[idx] != NULL; idx++) {
        id v = ARE_AsArray(ARE_ObjectIVar(manager, appIvarNames[idx]));
        if (v && ![candidates containsObject:v]) [candidates addObject:v];
    }

    // Generic ivar fallback: find any array/set ivar whose elements look like NEAppRule
    Class cls = object_getClass(manager);
    while (cls) {
        unsigned int count = 0;
        Ivar *ivars = class_copyIvarList(cls, &count);
        for (unsigned int i = 0; i < count; i++) {
            const char *type = ivar_getTypeEncoding(ivars[i]);
            if (!type || type[0] != '@') continue;
            @try {
                id raw = object_getIvar(manager, ivars[i]);
                NSArray *val = ARE_AsArray(raw);
                if (!ARE_RuleArrayLooksLikeRules(val)) continue;
                BOOL already = NO;
                for (NSArray *c in candidates) { if (c == val || [c isEqualToArray:val]) { already = YES; break; } }
                if (already) continue;
                [candidates addObject:val];
            } @catch (__unused NSException *e) {
                // ignore unreadable ivar
            }
        }
        if (ivars) free(ivars);
        cls = class_getSuperclass(cls);
    }
    return candidates;
}

/// iOS may return nil for `appRules` KVC and `_appRules` ivar while still printing the full
/// `appRules = ( { matchSigningIdentifier = ... } )` dump inside `-[NEAppProxyProviderManager description]`.
/// Parse every `matchSigningIdentifier = xxx` token from that text block.
static NSArray<NSString *> *ARE_SigningIdentifiersInDescriptionText(NSString *desc) {
    if (![desc isKindOfClass:[NSString class]] || desc.length == 0) return @[];
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"matchSigningIdentifier\\s*=\\s*\"?([A-Za-z0-9._-]+)\"?" options:0 error:nil];
    if (!re) return @[];
    NSArray<NSTextCheckingResult *> *matches = [re matchesInString:desc options:0 range:NSMakeRange(0, desc.length)];
    NSMutableArray<NSString *> *ids = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (NSTextCheckingResult *m in matches) {
        if ([m numberOfRanges] < 2) continue;
        NSString *ident = [desc substringWithRange:[m rangeAtIndex:1]];
        NSString *lower = ident.lowercaseString;
        if (ident.length == 0 || [seen containsObject:lower]) continue;
        [seen addObject:lower];
        [ids addObject:ident];
    }
    return ids;
}

NSArray<NSString *> *AppRouteExtractVPNBoundIdentifiers(NSArray *managers) {
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (id manager in managers) {
        NSArray *ruleArrays = ARE_RuleArraysFromManager(manager);
        for (NSArray *arr in ruleArrays) {
            for (id rule in arr) {
                NSString *ident = ARE_IdentifierFromRule(rule);
                if (ident.length == 0) continue;
                NSString *lower = [ident lowercaseString];
                if ([seen containsObject:lower]) continue;
                [seen addObject:lower];
                [out addObject:ident];
            }
        }
        // Fallback when runtime KVC/ivar fields are hidden by the OS
        NSString *desc = nil;
        @try { desc = [manager description]; } @catch (__unused NSException *e) { desc = nil; }
        for (NSString *ident in ARE_SigningIdentifiersInDescriptionText(desc)) {
            NSString *lower = ident.lowercaseString;
            if ([seen containsObject:lower]) continue;
            [seen addObject:lower];
            [out addObject:ident];
        }
    }
    return out;
}

NSArray<NSString *> *AppRouteExtractVPNSafariDomains(NSArray *managers) {
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (id manager in managers) {
        id v = ARE_AsArray(ARE_AnyKey(manager, @[ @"safariDomains", @"safariDomain" ]));
        if (!v) {
            v = ARE_AsArray(ARE_ObjectIVar(manager, "_safariDomains"));
        }
        if ([v isKindOfClass:[NSArray class]]) {
            for (id d in (NSArray *)v) {
                if ([d isKindOfClass:[NSString class]] && [(NSString *)d length] > 0 && ![out containsObject:d]) {
                    [out addObject:d];
                }
            }
        }
    }
    return out;
}

NSString *AppRouteRuntimeDiagnostics(NSArray *managers) {
    NSMutableString *lines = [NSMutableString string];
    for (id manager in managers) {
        [lines appendFormat:@"Manager class: %@\n", NSStringFromClass(object_getClass(manager))];
        Class cls = object_getClass(manager);
        while (cls) {
            unsigned int count = 0;
            Ivar *ivars = class_copyIvarList(cls, &count);
            for (unsigned int i = 0; i < count; i++) {
                const char *iname = ivar_getName(ivars[i]);
                NSString *name = iname ? [NSString stringWithUTF8String:iname] : @"?";
                NSString *lower = name.lowercaseString;
                if ([lower rangeOfString:@"rule"].location != NSNotFound ||
                    [lower rangeOfString:@"safari"].location != NSNotFound ||
                    [lower rangeOfString:@"app"].location != NSNotFound) {
                    const char *type = ivar_getTypeEncoding(ivars[i]);
                    if (type && type[0] == '@') {
                        @try {
                            id val = object_getIvar(manager, ivars[i]);
                            NSString *desc = val ? [NSString stringWithFormat:@"%@ (count=%@)", NSStringFromClass(object_getClass(val)), [val respondsToSelector:@selector(count)] ? [NSString stringWithFormat:@"%lu", (unsigned long)[val count]] : @"?"] : @"nil";
                            [lines appendFormat:@"  ivar %s = %@\n", iname, desc];
                        } @catch (__unused NSException *e) {
                            [lines appendFormat:@"  ivar %s (unreadable)\n", iname];
                        }
                    }
                }
            }
            if (ivars) free(ivars);
            cls = class_getSuperclass(cls);
        }
        [lines appendString:@"appRules respondsToSelector: "];
        [lines appendString:([manager respondsToSelector:NSSelectorFromString(@"appRules")] ? @"YES\n" : @"NO\n")];
        id kvcVal = ARE_SafeKVC(manager, @"appRules");
        NSArray *kvcArr = ARE_AsArray(kvcVal);
        [lines appendFormat:@"appRules KVC raw class: %@, normalized count: %lu\n",
            kvcVal ? NSStringFromClass(object_getClass(kvcVal)) : @"nil",
            (unsigned long)(kvcArr ? kvcArr.count : 0)];
        NSArray<NSString *> *descIDs = ARE_SigningIdentifiersInDescriptionText([manager description]);
        [lines appendFormat:@"description parsed count: %lu -> %@\n\n",
            (unsigned long)descIDs.count,
            [descIDs componentsJoinedByString:@", "]];
    }
    return lines.length ? lines : @"无管理器实例";
}

uint64_t AppRouteAvailableMemoryBytes(void) {
    if (@available(iOS 13.0, *)) {
        return (uint64_t)os_proc_available_memory();
    }
    return 0;
}

uint64_t AppRoutePhysFootprintBytes(void) {
    task_vm_info_data_t vmInfo;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vmInfo, &count);
    if (kr == KERN_SUCCESS) {
        return (uint64_t)vmInfo.phys_footprint;
    }
    return 0;
}
