#import "AppRouteBridge.h"
#import <objc/runtime.h>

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
    return @"";
}

static NSArray *ARE_RuleArraysFromManager(id manager) {
    if (!manager) return @[];
    NSMutableArray *candidates = [NSMutableArray array];
    for (NSString *key in @[ @"appRules", @"applicationRules", @"appProxyRules" ]) {
        id v = ARE_SafeKVC(manager, key);
        if ([v isKindOfClass:[NSArray class]]) [candidates addObject:v];
    }
    const char *appIvarNames[] = { "_appRules", "_applicationRules", "_appProxyRules", NULL };
    for (int idx = 0; appIvarNames[idx] != NULL; idx++) {
        id v = ARE_ObjectIVar(manager, appIvarNames[idx]);
        if ([v isKindOfClass:[NSArray class]] && ![candidates containsObject:v]) [candidates addObject:v];
    }

    // Generic ivar fallback: find any NSArray ivar whose elements look like NEAppRule (respond to matchSigningIdentifier or have _matchSigningIdentifier)
    Class cls = object_getClass(manager);
    while (cls) {
        unsigned int count = 0;
        Ivar *ivars = class_copyIvarList(cls, &count);
        for (unsigned int i = 0; i < count; i++) {
            const char *type = ivar_getTypeEncoding(ivars[i]);
            if (!type || type[0] != '@') continue;
            @try {
                id val = object_getIvar(manager, ivars[i]);
                if (![val isKindOfClass:[NSArray class]] || [(NSArray *)val count] == 0) continue;
                BOOL already = NO;
                for (NSArray *c in candidates) { if (c == val) { already = YES; break; } }
                if (already) continue;
                id first = [(NSArray *)val firstObject];
                if (ARE_SafeKVC(first, @"matchSigningIdentifier") != nil || ARE_ObjectIVar(first, "_matchSigningIdentifier") != nil) {
                    [candidates addObject:val];
                }
            } @catch (__unused NSException *e) {
                // ignore unreadable ivar
            }
        }
        if (ivars) free(ivars);
        cls = class_getSuperclass(cls);
    }
    return candidates;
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
    }
    return out;
}

NSArray<NSString *> *AppRouteExtractVPNSafariDomains(NSArray *managers) {
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (id manager in managers) {
        id v = ARE_AnyKey(manager, @[ @"safariDomains", @"safariDomain" ]);
        if (![v isKindOfClass:[NSArray class]]) {
            v = ARE_ObjectIVar(manager, "_safariDomains");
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
        [lines appendString:@"appRules KVC present: "];
        [lines appendString:([manager respondsToSelector:NSSelectorFromString(@"appRules")] ? @"YES\n\n" : @"NO\n\n")];
    }
    return lines.length ? lines : @"无管理器实例";
}
