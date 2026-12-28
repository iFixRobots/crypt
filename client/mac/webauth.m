// Native macOS WKWebView sign-in sheet for authenticated private remote images
// (e.g. private WordPress.com P2 attachments returning HTTP 401/403).
// Uses Crypt's own app-scoped WKWebsiteDataStore (never touches Safari or Chrome),
// supports OAuth/Google SSO popup child windows, auto-completes when the target
// image returns HTTP 200 image/*, and wipes the handoff buffer on take.

#import <AppKit/AppKit.h>
#import <WebKit/WebKit.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern uint64_t blood_ui_post_event(uint64_t host, uint64_t kind, uint64_t mods, int64_t a, int64_t b);

enum {
    WEBAUTH_MAX_COOKIE = 16384,
    WEBAUTH_MAX_PAYLOAD = WEBAUTH_MAX_COOKIE * 2 + 4,
};

static pthread_mutex_t g_wa_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_wa_buf[WEBAUTH_MAX_PAYLOAD];
static uint64_t g_wa_len = 0;

static void wa_wipe(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

static BOOL wa_valid_https_url(const uint8_t *bytes, uint64_t len, NSURL **out_url) {
    if (!bytes || len < 9 || len > 4096) return NO;
    for (uint64_t i = 0; i < len; i++) {
        if (bytes[i] <= 0x20 || bytes[i] >= 0x7f) return NO;
    }
    NSString *s = [[NSString alloc] initWithBytes:bytes length:(NSUInteger)len encoding:NSUTF8StringEncoding];
    if (!s) return NO;
    NSURL *u = [NSURL URLWithString:s];
    if (!u || !u.scheme || ![u.scheme.lowercaseString isEqualToString:@"https"] || u.host.length == 0) {
        return NO;
    }
    if (out_url) *out_url = u;
    return YES;
}

static BOOL wa_ascii_cookie_token(NSString *s, BOOL is_name) {
    if (!s || s.length == 0 || s.length > 8192) return NO;
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    if (!d || d.length == 0) return NO;
    const uint8_t *p = (const uint8_t *)d.bytes;
    for (NSUInteger i = 0; i < d.length; i++) {
        uint8_t c = p[i];
        if (c < 0x20 || c >= 0x7f) return NO;
        if (c == ';' || c == '\r' || c == '\n') return NO;
        if (is_name && (c == '=' || c == ' ')) return NO;
    }
    return YES;
}

static BOOL wa_host_matches_domain(NSString *host, NSString *domain) {
    if (host.length == 0 || domain.length == 0) return NO;
    NSString *h = host.lowercaseString;
    NSString *d = domain.lowercaseString;
    while ([d hasPrefix:@"."]) d = [d substringFromIndex:1];
    if (d.length == 0) return NO;
    if ([h isEqualToString:d]) return YES;
    NSString *suffix = [@"." stringByAppendingString:d];
    return [h hasSuffix:suffix];
}

static BOOL wa_path_matches(NSString *req_path, NSString *cookie_path) {
    if (!cookie_path || cookie_path.length == 0 || [cookie_path isEqualToString:@"/"]) return YES;
    NSString *p = req_path.length > 0 ? req_path : @"/";
    if ([p isEqualToString:cookie_path]) return YES;
    if (![p hasPrefix:cookie_path]) return NO;
    if ([cookie_path hasSuffix:@"/"]) return YES;
    return p.length > cookie_path.length && [p characterAtIndex:cookie_path.length] == '/';
}

static void wa_append_cookie(NSMutableString *dst, NSHTTPCookie *c) {
    if (!wa_ascii_cookie_token(c.name, YES) || !wa_ascii_cookie_token(c.value, NO)) return;
    NSString *pair = [NSString stringWithFormat:@"%@=%@", c.name, c.value];
    NSUInteger extra = dst.length > 0 ? 2 : 0;
    if (dst.length + extra + pair.length > WEBAUTH_MAX_COOKIE) return;
    if (dst.length > 0) [dst appendString:@"; "];
    [dst appendString:pair];
}

@interface BloodCryptWebAuthPopup : NSObject <NSWindowDelegate, WKUIDelegate, WKNavigationDelegate>
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) WKWebView *webView;
@property (nonatomic, copy) void (^onClose)(BloodCryptWebAuthPopup *popup);
@end

@implementation BloodCryptWebAuthPopup
- (void)windowWillClose:(NSNotification *)note {
    (void)note;
    if (self.onClose) {
        void (^cb)(BloodCryptWebAuthPopup *) = self.onClose;
        self.onClose = nil;
        cb(self);
    }
}
- (void)webViewDidClose:(WKWebView *)webView {
    (void)webView;
    [self.window close];
}
- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action
decisionHandler:(void (^)(WKNavigationActionPolicy))handler {
    (void)webView;
    NSURL *u = action.request.URL;
    NSString *sch = u.scheme.lowercaseString;
    if ([sch isEqualToString:@"https"] || [u.absoluteString isEqualToString:@"about:blank"]) {
        handler(WKNavigationActionPolicyAllow);
    } else {
        handler(WKNavigationActionPolicyCancel);
    }
}
@end

@interface BloodCryptWebAuthController : NSObject <NSWindowDelegate, WKNavigationDelegate, WKUIDelegate>
@property (nonatomic, assign) uint64_t host;
@property (nonatomic, assign) uint64_t eventKind;
@property (nonatomic, strong) NSURL *targetURL;
@property (nonatomic, copy) NSString *targetHost;
@property (nonatomic, copy) NSString *parentDomain;
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) WKWebView *webView;
@property (nonatomic, strong) NSMutableArray<BloodCryptWebAuthPopup *> *popups;
@property (nonatomic, assign) BOOL finished;
@property (nonatomic, assign) BOOL capturing;
@end

static BloodCryptWebAuthController *g_active_webauth = nil;

@implementation BloodCryptWebAuthController

- (instancetype)initWithHost:(uint64_t)host event:(uint64_t)ev startURL:(NSURL *)startURL
                   targetURL:(NSURL *)targetURL parentDomain:(NSString *)parentDomain {
    self = [super init];
    if (!self) return nil;
    _host = host;
    _eventKind = ev;
    _targetURL = targetURL;
    _targetHost = targetURL.host.lowercaseString ?: @"";
    _parentDomain = parentDomain.lowercaseString ?: @"";
    _popups = [NSMutableArray array];

    NSRect frame = NSMakeRect(0, 0, 520, 700);
    NSWindowStyleMask mask = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable;
    _window = [[NSWindow alloc] initWithContentRect:frame styleMask:mask backing:NSBackingStoreBuffered defer:NO];
    _window.title = [NSString stringWithFormat:@"Sign in to %@", _targetHost];
    _window.releasedWhenClosed = NO;
    _window.delegate = self;
    [_window center];

    NSView *root = _window.contentView;
    CGFloat barH = 44.0;
    NSView *bar = [[NSView alloc] initWithFrame:NSMakeRect(0, frame.size.height - barH, frame.size.width, barH)];
    bar.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;

    NSTextField *label = [NSTextField labelWithString:[NSString stringWithFormat:@"Sign in to load images from %@", _targetHost]];
    label.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightMedium];
    label.textColor = [NSColor secondaryLabelColor];
    label.lineBreakMode = NSLineBreakByTruncatingTail;
    label.frame = NSMakeRect(14, 13, frame.size.width - 170, 18);
    label.autoresizingMask = NSViewWidthSizable;
    [bar addSubview:label];

    NSButton *cancelBtn = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(onCancel:)];
    cancelBtn.bezelStyle = NSBezelStyleRounded;
    cancelBtn.frame = NSMakeRect(frame.size.width - 150, 8, 68, 28);
    cancelBtn.autoresizingMask = NSViewMinXMargin;
    [bar addSubview:cancelBtn];

    NSButton *doneBtn = [NSButton buttonWithTitle:@"Done" target:self action:@selector(onDone:)];
    doneBtn.bezelStyle = NSBezelStyleRounded;
    doneBtn.frame = NSMakeRect(frame.size.width - 78, 8, 64, 28);
    doneBtn.autoresizingMask = NSViewMinXMargin;
    [bar addSubview:doneBtn];

    [root addSubview:bar];

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    cfg.websiteDataStore = [WKWebsiteDataStore defaultDataStore];
    cfg.preferences.javaScriptCanOpenWindowsAutomatically = YES;

    _webView = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, frame.size.width, frame.size.height - barH)
                                  configuration:cfg];
    _webView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    _webView.navigationDelegate = self;
    _webView.UIDelegate = self;
    // Use standard macOS Safari UA so Google SSO / WordPress login does not reject embedded webview.
    _webView.customUserAgent =
        @"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
    [root addSubview:_webView];

    [_webView loadRequest:[NSURLRequest requestWithURL:startURL]];
    [_window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    return self;
}

- (void)closePopups {
    NSArray<BloodCryptWebAuthPopup *> *copy = [self.popups copy];
    [self.popups removeAllObjects];
    for (BloodCryptWebAuthPopup *p in copy) {
        p.onClose = nil;
        [p.window close];
    }
}

- (void)finishWithSuccess:(BOOL)ok {
    if (self.finished) return;
    __strong BloodCryptWebAuthController *keep = self;
    uint64_t host = keep.host;
    uint64_t eventKind = keep.eventKind;
    keep.finished = YES;
    [keep closePopups];
    keep.webView.navigationDelegate = nil;
    keep.webView.UIDelegate = nil;
    keep.window.delegate = nil;
    [keep.window orderOut:nil];
    if (g_active_webauth == keep) g_active_webauth = nil;
    if (host != 0) {
        (void)blood_ui_post_event(host, eventKind, 0, ok ? 1 : 0, 0);
    }
}

- (void)captureCookiesAndFinish {
    if (self.finished || self.capturing) return;
    self.capturing = YES;
    WKHTTPCookieStore *store = self.webView.configuration.websiteDataStore.httpCookieStore;
    NSString *targetHost = self.targetHost;
    NSString *targetPath = self.targetURL.path.length > 0 ? self.targetURL.path : @"/";
    NSString *parentDomain = self.parentDomain;
    [store getAllCookies:^(NSArray<NSHTTPCookie *> *cookies) {
        NSMutableString *hostHeader = [NSMutableString string];
        NSMutableString *parentHeader = [NSMutableString string];
        NSDate *now = [NSDate date];
        for (NSHTTPCookie *c in cookies) {
            if (c.expiresDate && [c.expiresDate compare:now] != NSOrderedDescending) continue;
            NSString *cdom = c.domain.lowercaseString ?: @"";
            if (cdom.length == 0) continue;
            BOOL isDomainCookie = [cdom hasPrefix:@"."];
            NSString *bareDom = isDomainCookie ? [cdom substringFromIndex:1] : cdom;

            BOOL matchesTarget = NO;
            if (isDomainCookie) {
                matchesTarget = wa_host_matches_domain(targetHost, bareDom);
            } else {
                matchesTarget = [targetHost isEqualToString:bareDom];
            }
            if (matchesTarget && wa_path_matches(targetPath, c.path)) {
                wa_append_cookie(hostHeader, c);
            }

            if (parentDomain.length > 0 && isDomainCookie && wa_host_matches_domain(parentDomain, bareDom) &&
                wa_path_matches(@"/", c.path)) {
                wa_append_cookie(parentHeader, c);
            }
        }
        BOOL hasAny = (hostHeader.length > 0 || parentHeader.length > 0);
        if (hasAny) {
            NSString *payload = [NSString stringWithFormat:@"%@\n%@", hostHeader, parentHeader];
            NSData *utf8 = [payload dataUsingEncoding:NSUTF8StringEncoding];
            pthread_mutex_lock(&g_wa_lock);
            wa_wipe(g_wa_buf, sizeof(g_wa_buf));
            g_wa_len = 0;
            if (utf8 && utf8.length > 0 && utf8.length <= WEBAUTH_MAX_PAYLOAD) {
                memcpy(g_wa_buf, utf8.bytes, utf8.length);
                g_wa_len = (uint64_t)utf8.length;
            } else {
                hasAny = NO;
            }
            pthread_mutex_unlock(&g_wa_lock);
        }
        [self finishWithSuccess:hasAny];
    }];
}

- (void)onDone:(id)sender {
    (void)sender;
    [self captureCookiesAndFinish];
}

- (void)onCancel:(id)sender {
    (void)sender;
    [self finishWithSuccess:NO];
}

- (void)windowWillClose:(NSNotification *)note {
    (void)note;
    [self finishWithSuccess:NO];
}

- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action
decisionHandler:(void (^)(WKNavigationActionPolicy))handler {
    (void)webView;
    NSURL *u = action.request.URL;
    NSString *sch = u.scheme.lowercaseString;
    if ([sch isEqualToString:@"https"] || [u.absoluteString isEqualToString:@"about:blank"]) {
        handler(WKNavigationActionPolicyAllow);
    } else {
        handler(WKNavigationActionPolicyCancel);
    }
}

- (void)webView:(WKWebView *)webView decidePolicyForNavigationResponse:(WKNavigationResponse *)navigationResponse
decisionHandler:(void (^)(WKNavigationResponsePolicy))handler {
    (void)webView;
    if (navigationResponse.isForMainFrame && [navigationResponse.response isKindOfClass:[NSHTTPURLResponse class]]) {
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)navigationResponse.response;
        NSString *mime = http.MIMEType.lowercaseString ?: @"";
        NSString *rhost = http.URL.host.lowercaseString ?: @"";
        BOOL sameSite = [rhost isEqualToString:self.targetHost] ||
            (self.parentDomain.length > 0 && wa_host_matches_domain(rhost, self.parentDomain));
        if (http.statusCode == 200 && [mime hasPrefix:@"image/"] && sameSite) {
            handler(WKNavigationResponsePolicyAllow);
            __weak BloodCryptWebAuthController *weakSelf = self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(100 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                [weakSelf captureCookiesAndFinish];
            });
            return;
        }
    }
    handler(WKNavigationResponsePolicyAllow);
}

- (WKWebView *)webView:(WKWebView *)webView createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
   forNavigationAction:(WKNavigationAction *)navigationAction windowFeatures:(WKWindowFeatures *)windowFeatures {
    (void)webView;
    (void)windowFeatures;
    NSURL *u = navigationAction.request.URL;
    NSString *sch = u.scheme.lowercaseString;
    if (u && ![sch isEqualToString:@"https"] && ![u.absoluteString isEqualToString:@"about:blank"]) {
        return nil;
    }
    BloodCryptWebAuthPopup *popup = [[BloodCryptWebAuthPopup alloc] init];
    NSRect pf = NSMakeRect(0, 0, 500, 640);
    NSWindow *pwin = [[NSWindow alloc] initWithContentRect:pf
                                                 styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                                                   backing:NSBackingStoreBuffered
                                                     defer:NO];
    pwin.title = @"Sign in";
    pwin.releasedWhenClosed = NO;
    pwin.delegate = popup;
    [pwin center];
    WKWebView *pwv = [[WKWebView alloc] initWithFrame:pwin.contentView.bounds configuration:configuration];
    pwv.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    pwv.UIDelegate = popup;
    pwv.navigationDelegate = popup;
    pwv.customUserAgent = self.webView.customUserAgent;
    [pwin.contentView addSubview:pwv];
    popup.window = pwin;
    popup.webView = pwv;
    __weak BloodCryptWebAuthController *weakSelf = self;
    popup.onClose = ^(BloodCryptWebAuthPopup *closed) {
        [weakSelf.popups removeObject:closed];
    };
    [self.popups addObject:popup];
    [pwin makeKeyAndOrderFront:nil];
    return pwv;
}

@end

uint64_t blood_crypt_web_auth_open(uint64_t host, uint64_t event,
                                   const uint8_t *start_url, uint64_t start_len,
                                   const uint8_t *target_url, uint64_t target_len,
                                   const uint8_t *domain, uint64_t domain_len) {
    @autoreleasepool {
        if (!NSApp) return 0;
        NSURL *startU = nil;
        NSURL *targetU = nil;
        if (!wa_valid_https_url(start_url, start_len, &startU)) return 0;
        if (!wa_valid_https_url(target_url, target_len, &targetU)) return 0;
        NSString *parent = @"";
        if (domain && domain_len > 0 && domain_len <= 253) {
            parent = [[NSString alloc] initWithBytes:domain length:(NSUInteger)domain_len encoding:NSUTF8StringEncoding] ?: @"";
        }
        pthread_mutex_lock(&g_wa_lock);
        wa_wipe(g_wa_buf, sizeof(g_wa_buf));
        g_wa_len = 0;
        pthread_mutex_unlock(&g_wa_lock);

        if (g_active_webauth && !g_active_webauth.finished) {
            [g_active_webauth.window makeKeyAndOrderFront:nil];
            [NSApp activateIgnoringOtherApps:YES];
            return 1;
        }
        g_active_webauth = [[BloodCryptWebAuthController alloc] initWithHost:host
                                                                       event:event
                                                                    startURL:startU
                                                                   targetURL:targetU
                                                                parentDomain:parent];
        return g_active_webauth ? 1 : 0;
    }
}

uint64_t blood_crypt_web_auth_take(uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return 0;
    pthread_mutex_lock(&g_wa_lock);
    uint64_t n = g_wa_len;
    if (n > 0 && n <= cap) {
        memcpy(out, g_wa_buf, (size_t)n);
    } else {
        n = 0;
    }
    wa_wipe(g_wa_buf, sizeof(g_wa_buf));
    g_wa_len = 0;
    pthread_mutex_unlock(&g_wa_lock);
    return n;
}
