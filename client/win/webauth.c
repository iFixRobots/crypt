// Native Windows Edge WebView2 sign-in window for authenticated private remote images
// (e.g. private WordPress.com P2 attachments returning HTTP 401/403).
// Uses Crypt's own isolated WebView2 userDataFolder (%LOCALAPPDATA%\ly.anoma.inbox\webview2),
// never reads Edge/Chrome profiles, reference-counts WaSession across all async COM handlers,
// auto-completes ONLY on HTTP 200 image/* matching the target image URL, and wipes the handoff
// buffer immediately on take.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <WebView2.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

extern uint64_t blood_ui_post_event(uint64_t host, uint64_t kind, uint64_t mods, int64_t a, int64_t b);

enum {
    WA_MAX_COOKIE = 16384,
    WA_MAX_PAYLOAD = WA_MAX_COOKIE * 2 + 4,
    WA_BAR_H = 44,
    WA_ID_CANCEL = 101,
    WA_ID_DONE = 102,
    WA_MSG_CAPTURE = WM_APP + 1,
};

static INIT_ONCE g_wa_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_wa_lock;
static uint8_t g_wa_buf[WA_MAX_PAYLOAD];
static uint64_t g_wa_len = 0;

static BOOL CALLBACK wa_init_cs(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    InitializeCriticalSection(&g_wa_lock);
    return TRUE;
}

static void wa_ensure_lock(void) {
    InitOnceExecuteOnce(&g_wa_once, wa_init_cs, NULL, NULL);
}

static void wa_wipe(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    SecureZeroMemory(ptr, len);
}

static int wa_valid_https_ascii(const uint8_t *s, uint64_t len) {
    if (!s || len < 9 || len > 4096) return 0;
    if (_strnicmp((const char *)s, "https://", 8) != 0) return 0;
    for (uint64_t i = 0; i < len; i++) {
        if (s[i] <= 0x20 || s[i] >= 0x7f) return 0;
    }
    return 1;
}

static WCHAR *wa_utf8_to_wide(const uint8_t *s, uint64_t len) {
    if (!s || len == 0) {
        WCHAR *e = (WCHAR *)calloc(1, sizeof(WCHAR));
        return e;
    }
    int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)s, (int)len, NULL, 0);
    if (need <= 0) return NULL;
    WCHAR *w = (WCHAR *)malloc(((size_t)need + 1) * sizeof(WCHAR));
    if (!w) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)s, (int)len, w, need) != need) {
        free(w);
        return NULL;
    }
    w[need] = 0;
    return w;
}

static int wa_wide_to_ascii_cookie(LPCWSTR ws, char *out, size_t cap, int is_name) {
    if (!ws || !out || cap < 2) return 0;
    size_t j = 0;
    for (size_t i = 0; ws[i] != 0; i++) {
        WCHAR ch = ws[i];
        if (ch < 0x20 || ch >= 0x7f) return 0;
        if (ch == L';' || ch == L'\r' || ch == L'\n') return 0;
        if (is_name && (ch == L'=' || ch == L' ')) return 0;
        if (j + 1 >= cap) return 0;
        out[j++] = (char)ch;
    }
    out[j] = '\0';
    return j > 0 ? 1 : 0;
}

static void wa_extract_host_from_https(LPCWSTR url, WCHAR *out, size_t cap) {
    out[0] = 0;
    if (!url || _wcsnicmp(url, L"https://", 8) != 0) return;
    LPCWSTR p = url + 8;
    size_t j = 0;
    while (*p && *p != L'/' && *p != L'?' && *p != L'#' && *p != L':') {
        if (*p == L'@' || j + 1 >= cap) { out[0] = 0; return; }
        WCHAR c = *p++;
        if (c >= L'A' && c <= L'Z') c = (WCHAR)(c - L'A' + L'a');
        out[j++] = c;
    }
    out[j] = 0;
}

static void wa_extract_path_from_https(LPCWSTR url, WCHAR *out, size_t cap) {
    out[0] = 0;
    if (!url || _wcsnicmp(url, L"https://", 8) != 0) return;
    LPCWSTR p = url + 8;
    while (*p && *p != L'/' && *p != L'?' && *p != L'#') p++;
    if (*p != L'/') {
        if (cap >= 2) { out[0] = L'/'; out[1] = 0; }
        return;
    }
    size_t j = 0;
    while (*p && *p != L'?' && *p != L'#') {
        if (j + 1 >= cap) break;
        out[j++] = *p++;
    }
    out[j] = 0;
}

static int wa_host_matches_domain_w(LPCWSTR host, LPCWSTR domain) {
    if (!host || !domain || !host[0] || !domain[0]) return 0;
    while (*domain == L'.') domain++;
    if (!domain[0]) return 0;
    size_t hl = wcslen(host);
    size_t dl = wcslen(domain);
    if (hl < dl) return 0;
    if (hl == dl) return _wcsicmp(host, domain) == 0;
    return host[hl - dl - 1] == L'.' && _wcsicmp(host + (hl - dl), domain) == 0;
}

static void wa_append_pair(char *buf, size_t cap, size_t *len, const char *name, const char *val) {
    size_t nl = strlen(name);
    size_t vl = strlen(val);
    size_t extra = (*len > 0 ? 2 : 0);
    if (*len + extra + nl + 1 + vl >= cap) return;
    if (*len > 0) {
        buf[(*len)++] = ';';
        buf[(*len)++] = ' ';
    }
    memcpy(buf + *len, name, nl);
    *len += nl;
    buf[(*len)++] = '=';
    memcpy(buf + *len, val, vl);
    *len += vl;
    buf[*len] = '\0';
}

typedef struct WaSession WaSession;

struct WaSession {
    LONG ref;
    uint64_t host;
    uint64_t event_kind;
    HWND hwnd;
    HWND lbl;
    HWND btn_cancel;
    HWND btn_done;
    WCHAR *start_url;
    WCHAR *target_url;
    WCHAR target_host[260];
    WCHAR target_path[1024];
    WCHAR parent_domain[260];
    ICoreWebView2Controller *controller;
    ICoreWebView2 *webview;
    ICoreWebView2_2 *webview2;
    int com_init;
    int finished;
    int capturing;
};

static WaSession *g_active = NULL;
static int g_class_registered = 0;

static void wa_session_addref(WaSession *s) {
    if (s) InterlockedIncrement(&s->ref);
}

static void wa_session_release(WaSession *s) {
    if (!s) return;
    if (InterlockedDecrement(&s->ref) == 0) {
        free(s->start_url);
        free(s->target_url);
        free(s);
    }
}

typedef struct {
    const ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandlerVtbl *lpVtbl;
    LONG ref;
    WaSession *s;
} WaEnvHandler;

typedef struct {
    const ICoreWebView2CreateCoreWebView2ControllerCompletedHandlerVtbl *lpVtbl;
    LONG ref;
    WaSession *s;
} WaCtrlHandler;

typedef struct {
    const ICoreWebView2NavigationStartingEventHandlerVtbl *lpVtbl;
    LONG ref;
    WaSession *s;
} WaNavHandler;

typedef struct {
    const ICoreWebView2WebResourceResponseReceivedEventHandlerVtbl *lpVtbl;
    LONG ref;
    WaSession *s;
} WaRespHandler;

typedef struct {
    const ICoreWebView2GetCookiesCompletedHandlerVtbl *lpVtbl;
    LONG ref;
    WaSession *s;
} WaCookieHandler;

static void wa_finish(WaSession *s, int ok) {
    if (!s || s->finished) return;
    wa_session_addref(s);
    s->finished = 1;
    if (s->webview2) { ICoreWebView2_2_Release(s->webview2); s->webview2 = NULL; }
    if (s->webview) { ICoreWebView2_Release(s->webview); s->webview = NULL; }
    if (s->controller) {
        ICoreWebView2Controller_Close(s->controller);
        ICoreWebView2Controller_Release(s->controller);
        s->controller = NULL;
    }
    HWND w = s->hwnd;
    s->hwnd = NULL;
    int had_active = 0;
    if (g_active == s) {
        g_active = NULL;
        had_active = 1;
    }
    if (w && IsWindow(w)) {
        SetWindowLongPtrW(w, GWLP_USERDATA, 0);
        DestroyWindow(w);
    }
    uint64_t h = s->host;
    uint64_t ev = s->event_kind;
    if (s->com_init) {
        s->com_init = 0;
        CoUninitialize();
    }
    if (had_active) wa_session_release(s);
    wa_session_release(s);
    if (h != 0) {
        (void)blood_ui_post_event(h, ev, 0, ok ? 1 : 0, 0);
    }
}

static void wa_capture_cookies(WaSession *s);

// --- Cookie handler ---
static HRESULT STDMETHODCALLTYPE wa_ck_qi(ICoreWebView2GetCookiesCompletedHandler *This, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ICoreWebView2GetCookiesCompletedHandler)) {
        *ppv = This;
        InterlockedIncrement(&((WaCookieHandler *)This)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wa_ck_addref(ICoreWebView2GetCookiesCompletedHandler *This) {
    return (ULONG)InterlockedIncrement(&((WaCookieHandler *)This)->ref);
}
static ULONG STDMETHODCALLTYPE wa_ck_release(ICoreWebView2GetCookiesCompletedHandler *This) {
    ULONG r = (ULONG)InterlockedDecrement(&((WaCookieHandler *)This)->ref);
    if (r == 0) {
        wa_session_release(((WaCookieHandler *)This)->s);
        free(This);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE wa_ck_invoke(ICoreWebView2GetCookiesCompletedHandler *This, HRESULT hr, ICoreWebView2CookieList *list) {
    WaSession *s = ((WaCookieHandler *)This)->s;
    if (!s || s->finished || g_active != s) return S_OK;
    int has_any = 0;
    if (SUCCEEDED(hr) && list) {
        UINT32 count = 0;
        if (SUCCEEDED(ICoreWebView2CookieList_get_Count(list, &count))) {
            char *host_hdr = (char *)calloc(1, WA_MAX_COOKIE + 1);
            char *parent_hdr = (char *)calloc(1, WA_MAX_COOKIE + 1);
            size_t hlen = 0, plen = 0;
            double now_s = (double)time(NULL);
            if (host_hdr && parent_hdr) {
                for (UINT32 i = 0; i < count; i++) {
                    ICoreWebView2Cookie *ck = NULL;
                    if (FAILED(ICoreWebView2CookieList_GetValueAtIndex(list, i, &ck)) || !ck) continue;
                    BOOL is_session = TRUE;
                    double exp = -1.0;
                    ICoreWebView2Cookie_get_IsSession(ck, &is_session);
                    ICoreWebView2Cookie_get_Expires(ck, &exp);
                    if (!is_session && exp > 0.0 && exp <= now_s) {
                        ICoreWebView2Cookie_Release(ck);
                        continue;
                    }
                    LPWSTR wname = NULL, wval = NULL, wdom = NULL, wpath = NULL;
                    ICoreWebView2Cookie_get_Name(ck, &wname);
                    ICoreWebView2Cookie_get_Value(ck, &wval);
                    ICoreWebView2Cookie_get_Domain(ck, &wdom);
                    ICoreWebView2Cookie_get_Path(ck, &wpath);
                    char name[1024], val[8192];
                    if (wa_wide_to_ascii_cookie(wname, name, sizeof(name), 1) &&
                        wa_wide_to_ascii_cookie(wval, val, sizeof(val), 0)) {
                        wa_append_pair(host_hdr, WA_MAX_COOKIE + 1, &hlen, name, val);
                        if (s->parent_domain[0] != 0 && wdom && wdom[0] == L'.' &&
                            wa_host_matches_domain_w(s->parent_domain, wdom) &&
                            (!wpath || wpath[0] == 0 || wcscmp(wpath, L"/") == 0)) {
                            wa_append_pair(parent_hdr, WA_MAX_COOKIE + 1, &plen, name, val);
                        }
                    }
                    wa_wipe(val, sizeof(val));
                    if (wname) CoTaskMemFree(wname);
                    if (wval) CoTaskMemFree(wval);
                    if (wdom) CoTaskMemFree(wdom);
                    if (wpath) CoTaskMemFree(wpath);
                    ICoreWebView2Cookie_Release(ck);
                }
                if (hlen > 0 || plen > 0) {
                    wa_ensure_lock();
                    EnterCriticalSection(&g_wa_lock);
                    wa_wipe(g_wa_buf, sizeof(g_wa_buf));
                    g_wa_len = 0;
                    if (hlen + 1 + plen <= WA_MAX_PAYLOAD) {
                        if (hlen > 0) memcpy(g_wa_buf, host_hdr, hlen);
                        g_wa_buf[hlen] = '\n';
                        if (plen > 0) memcpy(g_wa_buf + hlen + 1, parent_hdr, plen);
                        g_wa_len = (uint64_t)(hlen + 1 + plen);
                        has_any = 1;
                    }
                    LeaveCriticalSection(&g_wa_lock);
                }
            }
            if (host_hdr) { wa_wipe(host_hdr, WA_MAX_COOKIE + 1); free(host_hdr); }
            if (parent_hdr) { wa_wipe(parent_hdr, WA_MAX_COOKIE + 1); free(parent_hdr); }
        }
    }
    wa_finish(s, has_any);
    return S_OK;
}
static const ICoreWebView2GetCookiesCompletedHandlerVtbl g_ck_vtbl = {
    wa_ck_qi, wa_ck_addref, wa_ck_release, wa_ck_invoke
};

static void wa_capture_cookies(WaSession *s) {
    if (!s || s->finished || s->capturing) return;
    s->capturing = 1;
    if (!s->webview2) {
        wa_finish(s, 0);
        return;
    }
    ICoreWebView2CookieManager *mgr = NULL;
    if (FAILED(ICoreWebView2_2_get_CookieManager(s->webview2, &mgr)) || !mgr) {
        wa_finish(s, 0);
        return;
    }
    WaCookieHandler *h = (WaCookieHandler *)calloc(1, sizeof(WaCookieHandler));
    if (!h) {
        ICoreWebView2CookieManager_Release(mgr);
        wa_finish(s, 0);
        return;
    }
    h->lpVtbl = &g_ck_vtbl;
    h->ref = 1;
    h->s = s;
    wa_session_addref(s);
    HRESULT hr = ICoreWebView2CookieManager_GetCookies(mgr, s->target_url, (ICoreWebView2GetCookiesCompletedHandler *)h);
    ICoreWebView2CookieManager_Release(mgr);
    wa_ck_release((ICoreWebView2GetCookiesCompletedHandler *)h);
    if (FAILED(hr)) wa_finish(s, 0);
}

// --- NavigationStarting handler (block non-https / non-about:blank) ---
static HRESULT STDMETHODCALLTYPE wa_nav_qi(ICoreWebView2NavigationStartingEventHandler *This, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ICoreWebView2NavigationStartingEventHandler)) {
        *ppv = This;
        InterlockedIncrement(&((WaNavHandler *)This)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wa_nav_addref(ICoreWebView2NavigationStartingEventHandler *This) {
    return (ULONG)InterlockedIncrement(&((WaNavHandler *)This)->ref);
}
static ULONG STDMETHODCALLTYPE wa_nav_release(ICoreWebView2NavigationStartingEventHandler *This) {
    ULONG r = (ULONG)InterlockedDecrement(&((WaNavHandler *)This)->ref);
    if (r == 0) {
        wa_session_release(((WaNavHandler *)This)->s);
        free(This);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE wa_nav_invoke(ICoreWebView2NavigationStartingEventHandler *This, ICoreWebView2 *sender, ICoreWebView2NavigationStartingEventArgs *args) {
    (void)This; (void)sender;
    if (!args) return S_OK;
    LPWSTR uri = NULL;
    if (SUCCEEDED(ICoreWebView2NavigationStartingEventArgs_get_Uri(args, &uri)) && uri) {
        if (_wcsnicmp(uri, L"https://", 8) != 0 && _wcsicmp(uri, L"about:blank") != 0) {
            ICoreWebView2NavigationStartingEventArgs_put_Cancel(args, TRUE);
        }
        CoTaskMemFree(uri);
    }
    return S_OK;
}
static const ICoreWebView2NavigationStartingEventHandlerVtbl g_nav_vtbl = {
    wa_nav_qi, wa_nav_addref, wa_nav_release, wa_nav_invoke
};

// --- WebResourceResponseReceived handler (auto-complete ONLY on 200 image/* matching the target image) ---
static HRESULT STDMETHODCALLTYPE wa_resp_qi(ICoreWebView2WebResourceResponseReceivedEventHandler *This, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ICoreWebView2WebResourceResponseReceivedEventHandler)) {
        *ppv = This;
        InterlockedIncrement(&((WaRespHandler *)This)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wa_resp_addref(ICoreWebView2WebResourceResponseReceivedEventHandler *This) {
    return (ULONG)InterlockedIncrement(&((WaRespHandler *)This)->ref);
}
static ULONG STDMETHODCALLTYPE wa_resp_release(ICoreWebView2WebResourceResponseReceivedEventHandler *This) {
    ULONG r = (ULONG)InterlockedDecrement(&((WaRespHandler *)This)->ref);
    if (r == 0) {
        wa_session_release(((WaRespHandler *)This)->s);
        free(This);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE wa_resp_invoke(ICoreWebView2WebResourceResponseReceivedEventHandler *This, ICoreWebView2 *sender, ICoreWebView2WebResourceResponseReceivedEventArgs *args) {
    (void)sender;
    WaSession *s = ((WaRespHandler *)This)->s;
    if (!s || s->finished || s->capturing || g_active != s || !args) return S_OK;
    ICoreWebView2WebResourceRequest *req = NULL;
    ICoreWebView2WebResourceResponseView *resp = NULL;
    if (SUCCEEDED(ICoreWebView2WebResourceResponseReceivedEventArgs_get_Request(args, &req)) && req &&
        SUCCEEDED(ICoreWebView2WebResourceResponseReceivedEventArgs_get_Response(args, &resp)) && resp) {
        int code = 0;
        if (SUCCEEDED(ICoreWebView2WebResourceResponseView_get_StatusCode(resp, &code)) && code == 200) {
            LPWSTR uri = NULL;
            if (SUCCEEDED(ICoreWebView2WebResourceRequest_get_Uri(req, &uri)) && uri) {
                int matches_target = (_wcsicmp(uri, s->target_url) == 0);
                if (!matches_target && s->target_path[0] != 0) {
                    WCHAR rhost[260], rpath[1024];
                    wa_extract_host_from_https(uri, rhost, 260);
                    wa_extract_path_from_https(uri, rpath, 1024);
                    if (_wcsicmp(rhost, s->target_host) == 0 && wcscmp(rpath, s->target_path) == 0) {
                        matches_target = 1;
                    }
                }
                if (matches_target) {
                    ICoreWebView2HttpResponseHeaders *hdrs = NULL;
                    if (SUCCEEDED(ICoreWebView2WebResourceResponseView_get_Headers(resp, &hdrs)) && hdrs) {
                        LPWSTR ct = NULL;
                        if (SUCCEEDED(ICoreWebView2HttpResponseHeaders_GetHeader(hdrs, L"Content-Type", &ct)) && ct) {
                            if (_wcsnicmp(ct, L"image/", 6) == 0 && s->hwnd) {
                                PostMessageW(s->hwnd, WA_MSG_CAPTURE, 0, 0);
                            }
                            CoTaskMemFree(ct);
                        }
                        ICoreWebView2HttpResponseHeaders_Release(hdrs);
                    }
                }
                CoTaskMemFree(uri);
            }
        }
    }
    if (resp) ICoreWebView2WebResourceResponseView_Release(resp);
    if (req) ICoreWebView2WebResourceRequest_Release(req);
    return S_OK;
}
static const ICoreWebView2WebResourceResponseReceivedEventHandlerVtbl g_resp_vtbl = {
    wa_resp_qi, wa_resp_addref, wa_resp_release, wa_resp_invoke
};

// --- Controller created handler ---
static HRESULT STDMETHODCALLTYPE wa_ctrl_qi(ICoreWebView2CreateCoreWebView2ControllerCompletedHandler *This, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ICoreWebView2CreateCoreWebView2ControllerCompletedHandler)) {
        *ppv = This;
        InterlockedIncrement(&((WaCtrlHandler *)This)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wa_ctrl_addref(ICoreWebView2CreateCoreWebView2ControllerCompletedHandler *This) {
    return (ULONG)InterlockedIncrement(&((WaCtrlHandler *)This)->ref);
}
static ULONG STDMETHODCALLTYPE wa_ctrl_release(ICoreWebView2CreateCoreWebView2ControllerCompletedHandler *This) {
    ULONG r = (ULONG)InterlockedDecrement(&((WaCtrlHandler *)This)->ref);
    if (r == 0) {
        wa_session_release(((WaCtrlHandler *)This)->s);
        free(This);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE wa_ctrl_invoke(ICoreWebView2CreateCoreWebView2ControllerCompletedHandler *This, HRESULT hr, ICoreWebView2Controller *ctrl) {
    WaSession *s = ((WaCtrlHandler *)This)->s;
    if (!s || s->finished || g_active != s) {
        if (ctrl) ICoreWebView2Controller_Close(ctrl);
        return S_OK;
    }
    if (FAILED(hr) || !ctrl) {
        wa_finish(s, 0);
        return S_OK;
    }
    s->controller = ctrl;
    ICoreWebView2Controller_AddRef(ctrl);
    if (FAILED(ICoreWebView2Controller_get_CoreWebView2(ctrl, &s->webview)) || !s->webview) {
        wa_finish(s, 0);
        return S_OK;
    }
    (void)ICoreWebView2_QueryInterface(s->webview, &IID_ICoreWebView2_2, (void **)&s->webview2);

    RECT rc;
    GetClientRect(s->hwnd, &rc);
    rc.top = WA_BAR_H;
    if (rc.bottom < rc.top) rc.bottom = rc.top;
    ICoreWebView2Controller_put_Bounds(ctrl, rc);
    ICoreWebView2Controller_put_IsVisible(ctrl, TRUE);

    EventRegistrationToken tok;
    WaNavHandler *nh = (WaNavHandler *)calloc(1, sizeof(WaNavHandler));
    if (nh) {
        nh->lpVtbl = &g_nav_vtbl;
        nh->ref = 1;
        nh->s = s;
        wa_session_addref(s);
        ICoreWebView2_add_NavigationStarting(s->webview, (ICoreWebView2NavigationStartingEventHandler *)nh, &tok);
        wa_nav_release((ICoreWebView2NavigationStartingEventHandler *)nh);
    }
    if (s->webview2) {
        WaRespHandler *rh = (WaRespHandler *)calloc(1, sizeof(WaRespHandler));
        if (rh) {
            rh->lpVtbl = &g_resp_vtbl;
            rh->ref = 1;
            rh->s = s;
            wa_session_addref(s);
            ICoreWebView2_2_add_WebResourceResponseReceived(s->webview2, (ICoreWebView2WebResourceResponseReceivedEventHandler *)rh, &tok);
            wa_resp_release((ICoreWebView2WebResourceResponseReceivedEventHandler *)rh);
        }
    }
    ICoreWebView2_Navigate(s->webview, s->start_url);
    return S_OK;
}
static const ICoreWebView2CreateCoreWebView2ControllerCompletedHandlerVtbl g_ctrl_vtbl = {
    wa_ctrl_qi, wa_ctrl_addref, wa_ctrl_release, wa_ctrl_invoke
};

// --- Environment created handler ---
static HRESULT STDMETHODCALLTYPE wa_env_qi(ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler *This, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler)) {
        *ppv = This;
        InterlockedIncrement(&((WaEnvHandler *)This)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wa_env_addref(ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler *This) {
    return (ULONG)InterlockedIncrement(&((WaEnvHandler *)This)->ref);
}
static ULONG STDMETHODCALLTYPE wa_env_release(ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler *This) {
    ULONG r = (ULONG)InterlockedDecrement(&((WaEnvHandler *)This)->ref);
    if (r == 0) {
        wa_session_release(((WaEnvHandler *)This)->s);
        free(This);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE wa_env_invoke(ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler *This, HRESULT hr, ICoreWebView2Environment *env) {
    WaSession *s = ((WaEnvHandler *)This)->s;
    if (!s || s->finished || g_active != s) return S_OK;
    if (FAILED(hr) || !env || !s->hwnd) {
        wa_finish(s, 0);
        return S_OK;
    }
    WaCtrlHandler *ch = (WaCtrlHandler *)calloc(1, sizeof(WaCtrlHandler));
    if (!ch) {
        wa_finish(s, 0);
        return S_OK;
    }
    ch->lpVtbl = &g_ctrl_vtbl;
    ch->ref = 1;
    ch->s = s;
    wa_session_addref(s);
    HRESULT chr = ICoreWebView2Environment_CreateCoreWebView2Controller(env, s->hwnd, (ICoreWebView2CreateCoreWebView2ControllerCompletedHandler *)ch);
    wa_ctrl_release((ICoreWebView2CreateCoreWebView2ControllerCompletedHandler *)ch);
    if (FAILED(chr)) wa_finish(s, 0);
    return S_OK;
}
static const ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandlerVtbl g_env_vtbl = {
    wa_env_qi, wa_env_addref, wa_env_release, wa_env_invoke
};

static void wa_layout(WaSession *s) {
    if (!s || !s->hwnd) return;
    RECT rc;
    GetClientRect(s->hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (s->lbl) MoveWindow(s->lbl, 12, 13, w > 180 ? w - 180 : 10, 20, TRUE);
    if (s->btn_cancel) MoveWindow(s->btn_cancel, w - 156, 8, 70, 28, TRUE);
    if (s->btn_done) MoveWindow(s->btn_done, w - 80, 8, 68, 28, TRUE);
    if (s->controller) {
        RECT wr = { 0, WA_BAR_H, w, h > WA_BAR_H ? h : WA_BAR_H };
        ICoreWebView2Controller_put_Bounds(s->controller, wr);
    }
}

static LRESULT CALLBACK wa_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    WaSession *s = (WaSession *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg) {
        case WM_SIZE:
            wa_layout(s);
            return 0;
        case WM_COMMAND:
            if (LOWORD(wp) == WA_ID_DONE && s) {
                wa_capture_cookies(s);
                return 0;
            }
            if (LOWORD(wp) == WA_ID_CANCEL && s) {
                wa_finish(s, 0);
                return 0;
            }
            break;
        case WA_MSG_CAPTURE:
            if (s) wa_capture_cookies(s);
            return 0;
        case WM_CLOSE:
            if (s) {
                wa_finish(s, 0);
                return 0;
            }
            break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

uint64_t blood_crypt_web_auth_open(uint64_t host, uint64_t event,
                                   const uint8_t *start_url, uint64_t start_len,
                                   const uint8_t *target_url, uint64_t target_len,
                                   const uint8_t *domain, uint64_t domain_len) {
    if (!wa_valid_https_ascii(start_url, start_len) || !wa_valid_https_ascii(target_url, target_len)) {
        return 0;
    }
    wa_ensure_lock();
    EnterCriticalSection(&g_wa_lock);
    wa_wipe(g_wa_buf, sizeof(g_wa_buf));
    g_wa_len = 0;
    LeaveCriticalSection(&g_wa_lock);

    if (g_active && !g_active->finished && g_active->hwnd) {
        SetForegroundWindow(g_active->hwnd);
        return 1;
    }

    HINSTANCE hinst = GetModuleHandleW(NULL);
    if (!g_class_registered) {
        WNDCLASSW wc;
        ZeroMemory(&wc, sizeof(wc));
        wc.lpfnWndProc = wa_wndproc;
        wc.hInstance = hinst;
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
        wc.lpszClassName = L"CryptWebAuthWindow";
        if (!RegisterClassW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return 0;
        g_class_registered = 1;
    }

    WaSession *s = (WaSession *)calloc(1, sizeof(WaSession));
    if (!s) return 0;
    s->ref = 1;
    s->host = host;
    s->event_kind = event;
    s->start_url = wa_utf8_to_wide(start_url, start_len);
    s->target_url = wa_utf8_to_wide(target_url, target_len);
    if (!s->start_url || !s->target_url) {
        wa_session_release(s);
        return 0;
    }
    wa_extract_host_from_https(s->target_url, s->target_host, 260);
    wa_extract_path_from_https(s->target_url, s->target_path, 1024);
    if (domain && domain_len > 0 && domain_len <= 253) {
        WCHAR *pd = wa_utf8_to_wide(domain, domain_len);
        if (pd) {
            wcsncpy_s(s->parent_domain, 260, pd, _TRUNCATE);
            free(pd);
        }
    }

    HRESULT com_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (com_hr == S_OK || com_hr == S_FALSE) s->com_init = 1;

    WCHAR title[320];
    _snwprintf_s(title, 320, _TRUNCATE, L"Sign in to %s", s->target_host);
    HWND hwnd = CreateWindowExW(
        0, L"CryptWebAuthWindow", title,
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, 540, 720,
        NULL, NULL, hinst, NULL
    );
    if (!hwnd) {
        if (s->com_init) { s->com_init = 0; CoUninitialize(); }
        wa_session_release(s);
        return 0;
    }
    s->hwnd = hwnd;
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)s);

    HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    WCHAR label_text[340];
    _snwprintf_s(label_text, 340, _TRUNCATE, L"Sign in to load images from %s", s->target_host);
    s->lbl = CreateWindowExW(0, L"STATIC", label_text, WS_CHILD | WS_VISIBLE | SS_PATHELLIPSIS,
        12, 13, 340, 20, hwnd, NULL, hinst, NULL);
    s->btn_cancel = CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        360, 8, 70, 28, hwnd, (HMENU)(INT_PTR)WA_ID_CANCEL, hinst, NULL);
    s->btn_done = CreateWindowExW(0, L"BUTTON", L"Done", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        436, 8, 68, 28, hwnd, (HMENU)(INT_PTR)WA_ID_DONE, hinst, NULL);
    if (font) {
        SendMessageW(s->lbl, WM_SETFONT, (WPARAM)font, TRUE);
        SendMessageW(s->btn_cancel, WM_SETFONT, (WPARAM)font, TRUE);
        SendMessageW(s->btn_done, WM_SETFONT, (WPARAM)font, TRUE);
    }
    wa_layout(s);

    WCHAR udf[MAX_PATH * 2];
    udf[0] = 0;
    WCHAR local_app[MAX_PATH];
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, MAX_PATH) > 0) {
        _snwprintf_s(udf, MAX_PATH * 2, _TRUNCATE, L"%s\\ly.anoma.inbox", local_app);
        CreateDirectoryW(udf, NULL);
        _snwprintf_s(udf, MAX_PATH * 2, _TRUNCATE, L"%s\\ly.anoma.inbox\\webview2", local_app);
        CreateDirectoryW(udf, NULL);
    }

    g_active = s;
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    WaEnvHandler *eh = (WaEnvHandler *)calloc(1, sizeof(WaEnvHandler));
    if (!eh) {
        wa_finish(s, 0);
        return 0;
    }
    eh->lpVtbl = &g_env_vtbl;
    eh->ref = 1;
    eh->s = s;
    wa_session_addref(s);
    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(NULL, udf[0] ? udf : NULL, NULL,
        (ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler *)eh);
    wa_env_release((ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler *)eh);
    if (FAILED(hr)) {
        wa_finish(s, 0);
        return 0;
    }
    return 1;
}

uint64_t blood_crypt_web_auth_take(uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return 0;
    wa_ensure_lock();
    EnterCriticalSection(&g_wa_lock);
    uint64_t n = g_wa_len;
    if (n > 0 && n <= cap) {
        memcpy(out, g_wa_buf, (size_t)n);
    } else {
        n = 0;
    }
    wa_wipe(g_wa_buf, sizeof(g_wa_buf));
    g_wa_len = 0;
    LeaveCriticalSection(&g_wa_lock);
    return n;
}
