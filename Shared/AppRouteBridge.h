#ifndef AppRouteBridge_h
#define AppRouteBridge_h

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Safely extracts bound app identifiers (bundle IDs / signing identifiers) from NEAppProxyProviderManager objects.
/// Uses @try/@catch KVC and object-ivar inspection; never raises on missing keys.
NSArray<NSString *> *AppRouteExtractVPNBoundIdentifiers(NSArray *managers);

/// Safely extracts Safari domains from VPN manager objects if present.
NSArray<NSString *> *AppRouteExtractVPNSafariDomains(NSArray *managers);

/// Human-readable dump of candidate runtime fields for diagnostics.
NSString *AppRouteRuntimeDiagnostics(NSArray *managers);

/// Remaining memory budget in bytes before the process hits its iOS Jetsam limit (`os_proc_available_memory`).
uint64_t AppRouteAvailableMemoryBytes(void);

/// Current resident `phys_footprint` in bytes reported by Mach `TASK_VM_INFO`.
uint64_t AppRoutePhysFootprintBytes(void);

NS_ASSUME_NONNULL_END

#endif /* AppRouteBridge_h */
