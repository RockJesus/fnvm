/*
 * fnscr — fnvm guest screen helper (macOS guest side)
 *
 * 作用：把客机上的任意一块显示器实时编码成 MJPEG 推给 fnvm 控制台，
 * 并把控制台上的鼠标/键盘事件按该显示器的坐标系注回客机。
 *
 * 抓帧两条路：
 *   1) ScreenCaptureKit 持久流（默认，10~20fps，SCStream 内部缩放到目标尺寸）
 *   2) CGDisplayCreateImage 单次抓取（SCK 不可用、或 /frame 单帧快照时使用）
 *
 * 编译（iMac，CLT SDK，x86_64 客机）：
 *   clang -O2 -fobjc-arc -x objective-c -o fnscr fnscr.m \
 *     -isysroot /Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk \
 *     -mmacosx-version-min=13.0 -arch x86_64 \
 *     -framework ApplicationServices -framework ImageIO -framework ScreenCaptureKit \
 *     -framework CoreMedia -framework CoreVideo -framework Foundation -framework AppKit
 *
 * 路由：
 *   GET /info                                            显示器列表
 *   GET /frame?id=<disp>&maxw=&q=                        单帧 JPEG
 *   GET /stream?id=<disp>&maxw=&q=&fps=                  multipart/x-mixed-replace
 *   GET /input?op=...                                    鼠标键盘注入
 *   GET /quit                                            退出（调试用）
 *
 * TCC：屏幕录制（抓帧）+ 辅助功能（注入 CGEvent）
 */
#import <Foundation/Foundation.h>
#import <ApplicationServices/ApplicationServices.h>
#import <ImageIO/ImageIO.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <AppKit/AppKit.h>

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#define MAXQ 2048
#define BOUNDARY "fnscrframe"
#define MAXSLOT 4

static void logmsg(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    time_t t = time(NULL); struct tm tmv; localtime_r(&t, &tmv);
    fprintf(stderr, "%02d:%02d:%02d ", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    vfprintf(stderr, fmt, ap); fputc('\n', stderr); fflush(stderr);
    va_end(ap);
}

/* ---------------- 参数解析 ---------------- */

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void urldecode(const char *in, char *out, size_t outsz) {
    size_t o = 0;
    while (*in && o + 1 < outsz) {
        if (*in == '%' && hexval(in[1]) >= 0 && hexval(in[2]) >= 0) {
            out[o++] = (char)(hexval(in[1]) * 16 + hexval(in[2]));
            in += 3;
        } else if (*in == '+') { out[o++] = ' '; in++; }
        else out[o++] = *in++;
    }
    out[o] = 0;
}

static int qraw(const char *qs, const char *key, char *out, size_t outsz) {
    size_t kl = strlen(key);
    const char *p = qs;
    while (p && *p) {
        if (strncmp(p, key, kl) == 0 && p[kl] == '=') {
            p += kl + 1;
            size_t o = 0;
            while (*p && *p != '&' && o + 1 < outsz) out[o++] = *p++;
            out[o] = 0;
            return 1;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    out[0] = 0;
    return 0;
}

static int qint(const char *qs, const char *key, int def) {
    char b[64];
    if (!qraw(qs, key, b, sizeof b) || !b[0]) return def;
    return atoi(b);
}

/* ---------------- 显示器 ---------------- */

typedef struct { CGDirectDisplayID id; int x, y, w, h, main; } dispinfo;

static int list_displays(dispinfo *out, int max) {
    CGDirectDisplayID ids[16];
    uint32_t n = 0;
    if (CGGetOnlineDisplayList(16, ids, &n) != kCGErrorSuccess) return 0;
    if (n > 16) n = 16;
    int c = 0;
    CGDirectDisplayID m = CGMainDisplayID();
    for (uint32_t i = 0; i < n; i++) {
        CGRect b = CGDisplayBounds(ids[i]);
        if (out && c < max) {
            out[c].id = ids[i];
            out[c].x = (int)b.origin.x; out[c].y = (int)b.origin.y;
            out[c].w = (int)b.size.width; out[c].h = (int)b.size.height;
            out[c].main = (ids[i] == m);
        }
        c++;
    }
    return c;
}

static int find_disp_into(CGDirectDisplayID did, dispinfo *out) {
    dispinfo ds[16];
    int n = list_displays(ds, 16);
    for (int i = 0; i < n; i++) if (ds[i].id == did) { if (out) *out = ds[i]; return 1; }
    return 0;
}

/* ---------------- JPEG 编码 ---------------- */

static unsigned char *encode_cgimage(CGImageRef scaled, int quality, size_t *outlen) {
    CFMutableDataRef data = CFDataCreateMutable(NULL, 0);
    if (!data) return NULL;
    CGImageDestinationRef dst = CGImageDestinationCreateWithData(data, CFSTR("public.jpeg"), 1, NULL);
    if (!dst) { CFRelease(data); return NULL; }
    int q = quality; if (q < 10) q = 10; if (q > 95) q = 95;
    CFStringRef qk = CFSTR("kCGImageDestinationLossyCompressionQuality");
    double qd = (double)q / 100.0;
    CFNumberRef qn = CFNumberCreate(NULL, kCFNumberDoubleType, &qd);
    CFDictionaryRef opts = CFDictionaryCreate(NULL, (const void **)&qk, (const void **)&qn, 1,
                                              &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CGImageDestinationAddImage(dst, scaled, opts);
    CGImageDestinationFinalize(dst);
    CFRelease(opts); CFRelease(qn); CFRelease(dst);
    CFIndex len = CFDataGetLength(data);
    unsigned char *buf = (unsigned char *)malloc((size_t)len);
    if (buf) memcpy(buf, CFDataGetBytePtr(data), (size_t)len);
    CFRelease(data);
    if (outlen) *outlen = (size_t)len;
    return buf;
}

/* CVPixelBuffer(32BGRA) -> JPEG，尺寸已由 SCStream 配置好 */
static unsigned char *encode_pixelbuffer(CVPixelBufferRef pb, int quality, size_t *outlen) {
    if (CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly) != kCVReturnSuccess) return NULL;
    size_t w = CVPixelBufferGetWidth(pb), h = CVPixelBufferGetHeight(pb);
    size_t bpr = CVPixelBufferGetBytesPerRow(pb);
    void *base = CVPixelBufferGetBaseAddress(pb);
    unsigned char *out = NULL;
    if (base && w && h) {
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(base, w, h, 8, bpr, cs,
                                                 kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little);
        CGColorSpaceRelease(cs);
        if (ctx) {
            CGImageRef img = CGBitmapContextCreateImage(ctx);
            if (img) { out = encode_cgimage(img, quality, outlen); CGImageRelease(img); }
            CGContextRelease(ctx);
        }
    }
    CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
    return out;
}

/* ---------------- SCK 采集槽 ---------------- */

typedef struct {
    CGDirectDisplayID did;
    int maxw, fps;
    CVPixelBufferRef latest;
    uint64_t seq;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int started;
    int failed;
} slot_t;

static slot_t g_slots[MAXSLOT];
static int g_slot_count = 0;
static pthread_mutex_t g_slot_alloc = PTHREAD_MUTEX_INITIALIZER;

/* ARC 下用 CFBridgingRetain 保住这些对象 */
static void *g_stream[MAXSLOT];
static void *g_output[MAXSLOT];
static void *g_filter[MAXSLOT];

static void store_frame(int idx, CVPixelBufferRef pb) {
    if (idx < 0 || idx >= MAXSLOT) return;
    slot_t *s = &g_slots[idx];
    pthread_mutex_lock(&s->lock);
    if (s->latest) CVPixelBufferRelease(s->latest);
    s->latest = pb ? (CVPixelBufferRef)CVPixelBufferRetain(pb) : NULL;
    s->seq++;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->lock);
}

@interface FnStreamOut : NSObject <SCStreamOutput>
@property (nonatomic) int slotIndex;
@end

@implementation FnStreamOut
- (void)stream:(SCStream *)stream didOutputSampleBuffer:(CMSampleBufferRef)sb
        ofType:(SCStreamOutputType)type {
    if (type != SCStreamOutputTypeScreen) return;
    if (!sb || !CMSampleBufferIsValid(sb)) return;
    CVImageBufferRef pb = CMSampleBufferGetImageBuffer(sb);
    if (!pb) return;
    CFArrayRef attach = CMSampleBufferGetSampleAttachmentsArray(sb, false);
    if (attach && CFArrayGetCount(attach) > 0) {
        CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(attach, 0);
        CFTypeRef st = CFDictionaryGetValue(d, (const void *)SCStreamFrameInfoStatus);
        if (st) {
            int v = 0;
            CFNumberRef num = (CFNumberRef)st;
            if (CFNumberGetValue(num, kCFNumberIntType, &v) && v != SCFrameStatusComplete) return;
        }
    }
    store_frame(_slotIndex, pb);
}
@end

static SCShareableContent *load_content(void) {
    __block SCShareableContent *res = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [SCShareableContent getShareableContentWithCompletionHandler:^(SCShareableContent *c, NSError *e) {
        if (c) res = c;
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 12ull * NSEC_PER_SEC)) != 0) return nil;
    return res;
}

static void stop_slot_stream(int idx) {
    if (idx < 0 || idx >= MAXSLOT) return;
    if (g_stream[idx]) {
        SCStream *st = (SCStream *)CFBridgingRelease(g_stream[idx]);
        g_stream[idx] = NULL;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [st stopCaptureWithCompletionHandler:^(NSError *e) { dispatch_semaphore_signal(sem); }];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 5ull * NSEC_PER_SEC));
    }
    if (g_output[idx]) { CFBridgingRelease(g_output[idx]); g_output[idx] = NULL; }
    if (g_filter[idx]) { CFBridgingRelease(g_filter[idx]); g_filter[idx] = NULL; }
}

/* 找到/建立该显示器的采集槽；返回槽索引，-1 表示失败（调用方走 CG 兜底） */
static int ensure_slot(CGDirectDisplayID did, int maxw, int fps) {
    pthread_mutex_lock(&g_slot_alloc);
    int idx = -1;
    for (int i = 0; i < g_slot_count; i++)
        if (g_slots[i].did == did) idx = i;

    if (idx >= 0 && g_slots[idx].started && !g_slots[idx].failed &&
        g_slots[idx].maxw == maxw && g_slots[idx].fps == fps) {
        pthread_mutex_unlock(&g_slot_alloc);
        return idx;
    }
    if (idx < 0) {
        if (g_slot_count >= MAXSLOT) { pthread_mutex_unlock(&g_slot_alloc); return -1; }
        idx = g_slot_count++;
        slot_t *s = &g_slots[idx];
        memset(s, 0, sizeof *s);
        s->did = did;
        pthread_mutex_init(&s->lock, NULL);
        pthread_cond_init(&s->cond, NULL);
    } else {
        stop_slot_stream(idx);
        g_slots[idx].started = 0;
        g_slots[idx].failed = 0;
    }
    g_slots[idx].maxw = maxw;
    g_slots[idx].fps = fps;
    pthread_mutex_unlock(&g_slot_alloc);

    dispinfo d;
    if (!find_disp_into(did, &d)) { g_slots[idx].failed = 1; return -1; }
    int tw = d.w, th = d.h;
    if (maxw > 0 && tw > maxw) {
        double f = (double)maxw / (double)tw;
        tw = maxw;
        th = (int)((double)th * f + 0.5);
    }
    if (tw & 1) tw++;
    if (th & 1) th++;

    SCShareableContent *content = load_content();
    if (!content) { logmsg("SCK: shareable content unavailable"); g_slots[idx].failed = 1; return -1; }

    SCDisplay *target = nil;
    for (SCDisplay *sc in content.displays)
        if (sc.displayID == did) { target = sc; break; }
    if (!target) { logmsg("SCK: display %u not found", (unsigned)did); g_slots[idx].failed = 1; return -1; }

    SCContentFilter *filter = [[SCContentFilter alloc] initWithDisplay:target excludingWindows:@[]];
    SCStreamConfiguration *cfg = [[SCStreamConfiguration alloc] init];
    cfg.width = (size_t)tw;
    cfg.height = (size_t)th;
    cfg.pixelFormat = kCVPixelFormatType_32BGRA;
    cfg.minimumFrameInterval = CMTimeMake(1, (int32_t)(fps > 0 ? fps : 10));
    cfg.queueDepth = 3;
    cfg.showsCursor = YES;
    cfg.capturesAudio = NO;
    cfg.scalesToFit = YES;
    cfg.preservesAspectRatio = YES;

    FnStreamOut *out = [[FnStreamOut alloc] init];
    out.slotIndex = idx;

    NSError *err = nil;
    SCStream *stream = [[SCStream alloc] initWithFilter:filter configuration:cfg delegate:nil];
    char qname[32]; snprintf(qname, sizeof qname, "fnscr.sck.%d", idx);
    dispatch_queue_t q = dispatch_queue_create(qname, DISPATCH_QUEUE_SERIAL);
    if (![stream addStreamOutput:out type:SCStreamOutputTypeScreen sampleHandlerQueue:q error:&err]) {
        logmsg("SCK: addStreamOutput failed: %s", err.localizedDescription.UTF8String ?: "?");
        g_slots[idx].failed = 1;
        return -1;
    }
    __block NSError *startErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [stream startCaptureWithCompletionHandler:^(NSError *e) {
        startErr = e;
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 12ull * NSEC_PER_SEC)) != 0) {
        logmsg("SCK: startCapture timeout");
        g_slots[idx].failed = 1;
        return -1;
    }
    if (startErr) {
        logmsg("SCK: startCapture error: %s", startErr.localizedDescription.UTF8String ?: "?");
        g_slots[idx].failed = 1;
        return -1;
    }
    g_stream[idx] = CFBridgingRetain(stream);
    g_output[idx] = CFBridgingRetain(out);
    g_filter[idx] = CFBridgingRetain(filter);
    g_slots[idx].started = 1;
    logmsg("SCK: slot %d display %u -> %dx%d @%dfps", idx, (unsigned)did, tw, th, fps);
    return idx;
}

/* ---------------- CG 单帧兜底 ---------------- */

static CGImageRef load_png(const char *path) {
    CFURLRef u = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, (CFIndex)strlen(path), false);
    if (!u) return NULL;
    CGImageSourceRef src = CGImageSourceCreateWithURL(u, NULL);
    CFRelease(u);
    if (!src) return NULL;
    CGImageRef img = CGImageSourceCreateImageAtIndex(src, 0, NULL);
    CFRelease(src);
    return img;
}

static CGImageRef scale_image(CGImageRef src, int maxw) {
    if (maxw <= 0 || (int)CGImageGetWidth(src) <= maxw) return (CGImageRef)CFRetain(src);
    double f = (double)maxw / (double)CGImageGetWidth(src);
    size_t tw = (size_t)maxw, th = (size_t)((double)CGImageGetHeight(src) * f + 0.5);
    if (th < 1) th = 1;
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(NULL, tw, th, 8, 0, cs, kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little);
    CGColorSpaceRelease(cs);
    if (!ctx) return (CGImageRef)CFRetain(src);
    CGContextSetInterpolationQuality(ctx, kCGInterpolationMedium);
    CGContextDrawImage(ctx, CGRectMake(0, 0, (CGFloat)tw, (CGFloat)th), src);
    CGImageRef out = CGBitmapContextCreateImage(ctx);
    CGContextRelease(ctx);
    return out ? out : (CGImageRef)CFRetain(src);
}

static unsigned char *capture_jpeg(CGDirectDisplayID did, int maxw, int quality, size_t *outlen) {
    CGImageRef img = CGDisplayCreateImage(did);
    if (!img) {
        dispinfo ds[16];
        int n = list_displays(ds, 16), idx = 0;
        for (int i = 0; i < n; i++) if (ds[i].id == did) { idx = i + 1; break; }
        if (idx > 0) {
            char cmd[512], path[128];
            snprintf(path, sizeof path, "/tmp/.fnscr-%u.png", (unsigned)did);
            snprintf(cmd, sizeof cmd, "/usr/sbin/screencapture -x -D %d '%s' >/dev/null 2>&1", idx, path);
            if (system(cmd) == 0) { img = load_png(path); unlink(path); }
        }
    }
    if (!img) return NULL;
    CGImageRef scaled = scale_image(img, maxw);
    CGImageRelease(img);
    unsigned char *out = encode_cgimage(scaled, quality, outlen);
    CGImageRelease(scaled);
    return out;
}

/* ---------------- 输入注入 ---------------- */

static CGPoint to_global(CGDirectDisplayID did, int x, int y) {
    dispinfo d;
    CGPoint p = CGPointMake((CGFloat)x, (CGFloat)y);
    if (find_disp_into(did, &d)) { p.x += d.x; p.y += d.y; }
    return p;
}

static CGEventFlags parse_flags(const char *s) {
    CGEventFlags f = 0;
    char buf[128]; urldecode(s, buf, sizeof buf);
    if (strstr(buf, "cmd"))   f |= kCGEventFlagMaskCommand;
    if (strstr(buf, "shift")) f |= kCGEventFlagMaskShift;
    if (strstr(buf, "opt") || strstr(buf, "alt")) f |= kCGEventFlagMaskAlternate;
    if (strstr(buf, "ctrl"))  f |= kCGEventFlagMaskControl;
    if (strstr(buf, "fn"))    f |= kCGEventFlagMaskSecondaryFn;
    return f;
}

static void post_mouse(CGEventType type, CGPoint p, CGMouseButton btn, CGEventFlags flags) {
    CGEventRef e = CGEventCreateMouseEvent(NULL, type, p, btn);
    if (!e) return;
    if (flags) CGEventSetFlags(e, flags);
    CGEventPost(kCGHIDEventTap, e);
    CFRelease(e);
}

static CGEventType mtype_down(CGMouseButton b) {
    if (b == kCGMouseButtonRight) return kCGEventRightMouseDown;
    if (b == 2) return kCGEventOtherMouseDown;
    return kCGEventLeftMouseDown;
}
static CGEventType mtype_up(CGMouseButton b) {
    if (b == kCGMouseButtonRight) return kCGEventRightMouseUp;
    if (b == 2) return kCGEventOtherMouseUp;
    return kCGEventLeftMouseUp;
}
static CGEventType mtype_drag(CGMouseButton b) {
    if (b == kCGMouseButtonRight) return kCGEventRightMouseDragged;
    if (b == 2) return kCGEventOtherMouseDragged;
    return kCGEventLeftMouseDragged;
}

/* ---------------- HTTP ---------------- */

static void send_all(int fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    while (len) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) return;
        p += n; len -= (size_t)n;
    }
}
static void send_str(int fd, const char *s) { send_all(fd, s, strlen(s)); }

static void http_head(int fd, int code, const char *ctype, size_t clen) {
    char h[512];
    const char *reason = code == 200 ? "OK" : (code == 400 ? "Bad Request" : "Internal Server Error");
    if (clen)
        snprintf(h, sizeof h,
            "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
            "Cache-Control: no-store, no-cache, must-revalidate\r\nAccess-Control-Allow-Origin: *\r\n"
            "Connection: close\r\n\r\n", code, reason, ctype, clen);
    else
        snprintf(h, sizeof h,
            "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nCache-Control: no-store\r\n"
            "Access-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n", code, reason, ctype);
    send_str(fd, h);
}

static void handle_info(int fd) {
    dispinfo ds[16];
    int n = list_displays(ds, 16);
    char body[MAXQ * 2]; size_t o = 0;
    o += (size_t)snprintf(body + o, sizeof body - o, "{\"ok\":true,\"displays\":[");
    for (int i = 0; i < n && o < sizeof body - 320; i++) {
        o += (size_t)snprintf(body + o, sizeof body - o,
            "%s{\"id\":%u,\"x\":%d,\"y\":%d,\"w\":%d,\"h\":%d,\"main\":%s}",
            i ? "," : "", (unsigned)ds[i].id, ds[i].x, ds[i].y, ds[i].w, ds[i].h,
            ds[i].main ? "true" : "false");
    }
    snprintf(body + o, sizeof body - o, "]}");
    http_head(fd, 200, "application/json", strlen(body));
    send_str(fd, body);
}

static void handle_frame(int fd, const char *qs) {
    int id = qint(qs, "id", 0);
    int maxw = qint(qs, "maxw", 1280);
    int q = qint(qs, "q", 55);
    CGDirectDisplayID did = id ? (CGDirectDisplayID)id : CGMainDisplayID();
    size_t len = 0;
    unsigned char *jpg = capture_jpeg(did, maxw, q, &len);
    if (!jpg) { http_head(fd, 500, "text/plain", 15); send_str(fd, "capture failed\n"); return; }
    http_head(fd, 200, "image/jpeg", len);
    send_all(fd, jpg, len);
    free(jpg);
}

static void handle_stream(int fd, const char *qs) {
    int id = qint(qs, "id", 0);
    int maxw = qint(qs, "maxw", 1280);
    int q = qint(qs, "q", 50);
    int fps = qint(qs, "fps", 10);
    if (fps < 1) fps = 1;
    if (fps > 30) fps = 30;
    CGDirectDisplayID did = id ? (CGDirectDisplayID)id : CGMainDisplayID();

    int idx = ensure_slot(did, maxw, fps);
    int use_cg = (idx < 0);

    char h[512];
    snprintf(h, sizeof h,
        "HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=" BOUNDARY "\r\n"
        "Cache-Control: no-store, no-cache, must-revalidate\r\nPragma: no-cache\r\n"
        "Access-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n");
    send_str(fd, h);

    uint64_t last = 0;
    unsigned char *cached = NULL;
    size_t cached_len = 0;
    double last_sent = 0;
    while (1) {
        unsigned char *jpg = NULL;
        size_t len = 0;

        if (!use_cg) {
            slot_t *s = &g_slots[idx];
            pthread_mutex_lock(&s->lock);
            if (s->seq == last) {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_nsec += 200 * 1000 * 1000;
                if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
                pthread_cond_timedwait(&s->cond, &s->lock, &ts);
            }
            if (s->seq != last && s->latest) {
                last = s->seq;
                CVPixelBufferRef pb = (CVPixelBufferRef)CVPixelBufferRetain(s->latest);
                pthread_mutex_unlock(&s->lock);
                jpg = encode_pixelbuffer(pb, q, &len);
                CVPixelBufferRelease(pb);
            } else {
                pthread_mutex_unlock(&s->lock);
                /* 静止画面：SCK 不再出新帧，1.2s 补发一次缓存帧，避免控制台看起来卡死 */
                struct timeval now; gettimeofday(&now, NULL);
                double t = (double)now.tv_sec + (double)now.tv_usec / 1e6;
                if (cached && (t - last_sent) > 1.2) {
                    jpg = (unsigned char *)malloc(cached_len);
                    if (jpg) { memcpy(jpg, cached, cached_len); len = cached_len; }
                }
            }
        } else {
            jpg = capture_jpeg(did, maxw, q, &len);
            if (!jpg) usleep(300000);
        }

        if (jpg) {
            char part[256];
            int hlen = snprintf(part, sizeof part,
                "--" BOUNDARY "\r\nContent-Type: image/jpeg\r\nContent-Length: %zu\r\n\r\n", len);
            send_all(fd, part, (size_t)hlen);
            send_all(fd, jpg, len);
            if (send(fd, "\r\n", 2, MSG_NOSIGNAL) <= 0) { free(jpg); break; }
            /* 缓存最后一帧用于补发 */
            if (!cached || cached_len != len) {
                unsigned char *nb = (unsigned char *)realloc(cached, len);
                if (nb) { cached = nb; cached_len = len; }
            }
            if (cached && cached_len == len) memcpy(cached, jpg, len);
            struct timeval tv2; gettimeofday(&tv2, NULL);
            last_sent = (double)tv2.tv_sec + (double)tv2.tv_usec / 1e6;
            free(jpg);
        }
        char probe;
        ssize_t pk = recv(fd, &probe, 1, MSG_PEEK | MSG_DONTWAIT);
        if (pk == 0) break;
    }
    if (cached) free(cached);
}

/* 可打印 ASCII → 美式键盘 (keycode, 是否需要 Shift)。
   带 keycode 的真实按键事件才被终端、输入框这类 App 认，光塞 unicode 字符串
   在 macOS 26 上会被整段丢掉（见 0.6.1 的踩坑）。 */
static int us_keycode(unsigned char c, int *shift) {
    *shift = 0;
    static const int lower[26] = {0, 11, 8, 2, 14, 3, 5, 4, 34, 38, 40, 37, 46,
                                  45, 31, 35, 12, 15, 1, 17, 32, 9, 13, 7, 16, 6};
    static const int digit[10] = {29, 18, 19, 20, 21, 23, 22, 26, 28, 25};
    if (c >= 'a' && c <= 'z') return lower[c - 'a'];
    if (c >= 'A' && c <= 'Z') { *shift = 1; return lower[c - 'A']; }
    if (c >= '0' && c <= '9') return digit[c - '0'];
    switch (c) {
        case ' ': return 49;  case '-': return 27;  case '=': return 24;
        case '[': return 33;  case ']': return 30;  case ';': return 41;
        case '\'': return 39; case ',': return 43;  case '.': return 47;
        case '/': return 44;  case '\\': return 42; case '`': return 50;
        case '!': *shift = 1; return 18;  case '@': *shift = 1; return 19;
        case '#': *shift = 1; return 20;  case '$': *shift = 1; return 21;
        case '%': *shift = 1; return 23;  case '^': *shift = 1; return 22;
        case '&': *shift = 1; return 26;  case '*': *shift = 1; return 28;
        case '(': *shift = 1; return 25;  case ')': *shift = 1; return 29;
        case '_': *shift = 1; return 27;  case '+': *shift = 1; return 24;
        case '{': *shift = 1; return 33;  case '}': *shift = 1; return 30;
        case ':': *shift = 1; return 41;  case '"': *shift = 1; return 39;
        case '<': *shift = 1; return 43;  case '>': *shift = 1; return 47;
        case '?': *shift = 1; return 44;  case '|': *shift = 1; return 42;
        case '~': *shift = 1; return 50;
        default: return -1;
    }
}

/* 打不出来的字符（中文等）：写进客机剪贴板，再按 Cmd+V。
   会覆盖客机当前剪贴板内容，这是远程控制台里最省事也最可靠的注入方式。 */
static void paste_text(const char *utf8) {
    @autoreleasepool {
        NSString *s = [NSString stringWithUTF8String:utf8];
        if (!s) return;
        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        [pb clearContents];
        [pb setString:s forType:NSPasteboardTypeString];
    }
    usleep(40000);
    CGEventRef kd = CGEventCreateKeyboardEvent(NULL, (CGKeyCode)9, true);   /* v */
    if (kd) {
        CGEventSetFlags(kd, kCGEventFlagMaskCommand);
        CGEventPost(kCGHIDEventTap, kd);
        CFRelease(kd);
    }
    usleep(15000);
    CGEventRef ku = CGEventCreateKeyboardEvent(NULL, (CGKeyCode)9, false);
    if (ku) {
        CGEventSetFlags(ku, kCGEventFlagMaskCommand);
        CGEventPost(kCGHIDEventTap, ku);
        CFRelease(ku);
    }
    usleep(20000);
}

static void handle_input(int fd, const char *qs) {
    char op[32] = {0};
    qraw(qs, "op", op, sizeof op);
    int id = qint(qs, "id", 0);
    CGDirectDisplayID did = id ? (CGDirectDisplayID)id : CGMainDisplayID();
    int x = qint(qs, "x", 0), y = qint(qs, "y", 0);
    int btn = qint(qs, "btn", 0);
    CGMouseButton mb = btn == 1 ? kCGMouseButtonRight : (btn == 2 ? (CGMouseButton)2 : kCGMouseButtonLeft);
    char fbuf[128] = {0}; qraw(qs, "flags", fbuf, sizeof fbuf);
    CGEventFlags flags = parse_flags(fbuf);
    CGPoint p = to_global(did, x, y);

    if (!strcmp(op, "move")) {
        post_mouse(kCGEventMouseMoved, p, kCGMouseButtonLeft, flags);
        CGWarpMouseCursorPosition(p);
    } else if (!strcmp(op, "down")) {
        CGWarpMouseCursorPosition(p);
        post_mouse(mtype_down(mb), p, mb, flags);
    } else if (!strcmp(op, "up")) {
        post_mouse(mtype_up(mb), p, mb, flags);
    } else if (!strcmp(op, "click") || !strcmp(op, "dblclick")) {
        CGWarpMouseCursorPosition(p);
        int times = !strcmp(op, "dblclick") ? 2 : 1;
        for (int i = 0; i < times; i++) {
            post_mouse(mtype_down(mb), p, mb, flags);
            usleep(15000);
            post_mouse(mtype_up(mb), p, mb, flags);
            if (times > 1) usleep(50000);
        }
    } else if (!strcmp(op, "drag")) {
        int x2 = qint(qs, "x2", x), y2 = qint(qs, "y2", y);
        CGPoint p2 = to_global(did, x2, y2);
        CGWarpMouseCursorPosition(p);
        post_mouse(mtype_down(mb), p, mb, flags);
        int steps = 10;
        for (int i = 1; i <= steps; i++) {
            CGPoint mid = CGPointMake(p.x + (p2.x - p.x) * i / steps, p.y + (p2.y - p.y) * i / steps);
            post_mouse(mtype_drag(mb), mid, mb, flags);
            usleep(10000);
        }
        post_mouse(mtype_up(mb), p2, mb, flags);
        CGWarpMouseCursorPosition(p2);
    } else if (!strcmp(op, "scroll")) {
        int dy = qint(qs, "dy", 0);
        CGWarpMouseCursorPosition(p);
        CGEventRef e = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitLine, 1, (int32_t)-dy);
        if (e) { CGEventSetLocation(e, p); CGEventPost(kCGHIDEventTap, e); CFRelease(e); }
    } else if (!strcmp(op, "text")) {
        char tbuf[MAXQ]; qraw(qs, "text", tbuf, sizeof tbuf);
        char dec[MAXQ]; urldecode(tbuf, dec, sizeof dec);
        size_t len = strlen(dec), i = 0;
        while (i < len) {
            unsigned char c = (unsigned char)dec[i];
            int shifted = 0;
            int kc = (c < 0x80) ? us_keycode(c, &shifted) : -1;
            if (kc >= 0) {
                CGEventFlags f = flags | (shifted ? kCGEventFlagMaskShift : 0);
                CGEventRef kd = CGEventCreateKeyboardEvent(NULL, (CGKeyCode)kc, true);
                CGEventRef ku = CGEventCreateKeyboardEvent(NULL, (CGKeyCode)kc, false);
                if (kd) { if (f) CGEventSetFlags(kd, f); CGEventPost(kCGHIDEventTap, kd); CFRelease(kd); }
                usleep(6000);
                if (ku) { if (f) CGEventSetFlags(ku, f); CGEventPost(kCGHIDEventTap, ku); CFRelease(ku); }
                usleep(6000);
                i++;
            } else {
                /* 连续一段不可直打的字符，一次粘贴掉 */
                size_t j = i;
                while (j < len) {
                    unsigned char d = (unsigned char)dec[j];
                    int sh = 0;
                    if (d < 0x80 && us_keycode(d, &sh) >= 0) break;
                    j++;
                }
                char seg[MAXQ];
                size_t m = j - i;
                if (m >= sizeof seg) m = sizeof seg - 1;
                memcpy(seg, dec + i, m);
                seg[m] = 0;
                paste_text(seg);
                i = j;
            }
        }
    } else if (!strcmp(op, "key")) {
        int code = qint(qs, "code", 0);
        int hold = qint(qs, "hold", 0);
        int cnt = qint(qs, "times", 1);
        if (cnt < 1) cnt = 1; if (cnt > 20) cnt = 20;
        for (int i = 0; i < cnt; i++) {
            CGEventRef kd = CGEventCreateKeyboardEvent(NULL, (CGKeyCode)code, true);
            if (kd) { if (flags) CGEventSetFlags(kd, flags); CGEventPost(kCGHIDEventTap, kd); CFRelease(kd); }
            if (!hold) {
                usleep(12000);
                CGEventRef ku = CGEventCreateKeyboardEvent(NULL, (CGKeyCode)code, false);
                if (ku) { if (flags) CGEventSetFlags(ku, flags); CGEventPost(kCGHIDEventTap, ku); CFRelease(ku); }
            }
            if (i + 1 < cnt) usleep(20000);
        }
    } else {
        http_head(fd, 400, "application/json", 21);
        send_str(fd, "{\"ok\":false,\"e\":1}\n");
        return;
    }
    http_head(fd, 200, "application/json", 12);
    send_str(fd, "{\"ok\":true}\n");
}

static void *conn_thread(void *arg) {
    int fd = (int)(intptr_t)arg;
    struct timeval tv = {20, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    char req[4096];
    ssize_t n = recv(fd, req, sizeof req - 1, 0);
    if (n <= 0) { close(fd); return NULL; }
    req[n] = 0;
    char *line_end = strstr(req, "\r\n");
    if (line_end) *line_end = 0;
    char method[16] = {0}, path[MAXQ] = {0};
    sscanf(req, "%15s %2047s", method, path);

    if (!strcmp(method, "OPTIONS")) { http_head(fd, 200, "text/plain", 0); close(fd); return NULL; }

    char *qs = strchr(path, '?');
    if (qs) { *qs = 0; qs++; } else qs = (char *)"";

    if (!strcmp(path, "/info")) handle_info(fd);
    else if (!strcmp(path, "/frame")) handle_frame(fd, qs);
    else if (!strcmp(path, "/stream")) handle_stream(fd, qs);
    else if (!strcmp(path, "/input")) handle_input(fd, qs);
    else if (!strcmp(path, "/quit")) { http_head(fd, 200, "text/plain", 4); send_str(fd, "bye\n"); exit(0); }
    else { http_head(fd, 400, "text/plain", 10); send_str(fd, "not found\n"); }

    close(fd);
    return NULL;
}

int main(int argc, char **argv) {
    int port = 9021;
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "-p") && i + 1 < argc) port = atoi(argv[++i]);

    signal(SIGPIPE, SIG_IGN);
    @autoreleasepool {
        int srv = socket(AF_INET, SOCK_STREAM, 0);
        if (srv < 0) { perror("socket"); return 1; }
        int on = 1;
        setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
        struct sockaddr_in a; memset(&a, 0, sizeof a);
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_ANY); a.sin_port = htons((uint16_t)port);
        if (bind(srv, (struct sockaddr *)&a, sizeof a) < 0) { perror("bind"); return 1; }
        if (listen(srv, 64) < 0) { perror("listen"); return 1; }
        logmsg("fnscr listening on :%d", port);

        while (1) {
            struct sockaddr_in c; socklen_t cl = sizeof c;
            int fd = accept(srv, (struct sockaddr *)&c, &cl);
            if (fd < 0) { if (errno == EINTR) continue; usleep(100000); continue; }
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
            pthread_t th;
            if (pthread_create(&th, NULL, conn_thread, (void *)(intptr_t)fd) == 0) pthread_detach(th);
            else close(fd);
        }
    }
    return 0;
}
