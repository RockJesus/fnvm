/*
 * dispctl — 客机显示器控制助手（fnvm 控制台「显示器」功能的后端）
 *
 * 用法:
 *   dispctl json                 输出当前显示器状态（JSON 单行）
 *   dispctl info                 输出人类可读状态
 *   dispctl modes                列出虚拟屏可用分辨率
 *   dispctl set <W> <H>          设置虚拟屏分辨率
 *   dispctl layout [real|qemu]   主屏设在实体屏(real)或虚拟屏(qemu)
 *   dispctl mirror               虚拟屏镜像实体屏
 *   dispctl unmirror             取消镜像
 *
 * 编译（在装有 Xcode CLT 的机器上交叉出 x86_64）:
 *   clang -O2 -isysroot $SDK -mmacosx-version-min=13.0 \
 *         -framework ApplicationServices -o dispctl dispctl.c
 */
#include <ApplicationServices/ApplicationServices.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static CGDirectDisplayID g_qemu = 0, g_real = 0;

static int find_displays(void) {
    CGDisplayCount n = 0;
    CGGetOnlineDisplayList(0, NULL, &n);
    CGDirectDisplayID ids[16];
    CGGetOnlineDisplayList(n > 16 ? 16 : n, ids, &n);
    g_qemu = 0; g_real = 0;
    for (unsigned i = 0; i < n; i++) {
        uint32_t v = CGDisplayVendorNumber(ids[i]);
        if (v == 0x756e6b6e || v == 0x1234) g_qemu = ids[i];
        else if (!g_real) g_real = ids[i];
    }
    return n;
}

static void print_json(CGDirectDisplayID d, const char *key, int comma) {
    if (!d) { printf("%s\"%s\":null", comma ? "," : "", key); return; }
    CGDisplayModeRef m = CGDisplayCopyDisplayMode(d);
    size_t hw_w = m ? CGDisplayModeGetPixelWidth(m) : 0;
    size_t hw_h = m ? CGDisplayModeGetPixelHeight(m) : 0;
    if (m) CFRelease(m);
    printf("%s\"%s\":{\"id\":%u,\"w\":%zu,\"h\":%zu,\"hw_w\":%zu,\"hw_h\":%zu,"
           "\"main\":%d,\"mirror\":%d,\"asleep\":%d}",
           comma ? "," : "", key, (unsigned)d,
           CGDisplayPixelsWide(d), CGDisplayPixelsHigh(d), hw_w, hw_h,
           CGDisplayIsMain(d) ? 1 : 0, CGDisplayIsInMirrorSet(d) ? 1 : 0,
           CGDisplayIsAsleep(d) ? 1 : 0);
}

int main(int argc, char **argv) {
    CGDisplayCount total = find_displays();
    const char *cmd = argc > 1 ? argv[1] : "info";

    if (!strcmp(cmd, "json") || !strcmp(cmd, "info")) {
        if (!strcmp(cmd, "json")) {
            printf("{\"ok\":true,\"count\":%d,", (int)total);
            print_json(g_qemu, "virtual", 0);
            printf(",");
            print_json(g_real, "physical", 0);
            printf(",\"mirrored\":%s}\n", (total < 2) ? "true" : "false");
            return 0;
        }
        printf("count=%d qemu=%u real=%u\n", (int)total, (unsigned)g_qemu, (unsigned)g_real);
        if (g_qemu)
            printf("virtual %zux%zu main=%d mirror=%d asleep=%d\n",
                   CGDisplayPixelsWide(g_qemu), CGDisplayPixelsHigh(g_qemu),
                   CGDisplayIsMain(g_qemu), CGDisplayIsInMirrorSet(g_qemu), CGDisplayIsAsleep(g_qemu));
        if (g_real)
            printf("physical %zux%zu main=%d mirror=%d asleep=%d\n",
                   CGDisplayPixelsWide(g_real), CGDisplayPixelsHigh(g_real),
                   CGDisplayIsMain(g_real), CGDisplayIsInMirrorSet(g_real), CGDisplayIsAsleep(g_real));
        return 0;
    }

    if (!g_qemu) {
        printf("{\"ok\":false,\"error\":\"no virtual display\"}\n");
        return 2;
    }

    if (!strcmp(cmd, "modes")) {
        CFArrayRef arr = CGDisplayCopyAllDisplayModes(g_qemu, NULL);
        CFIndex c = arr ? CFArrayGetCount(arr) : 0;
        for (CFIndex i = 0; i < c; i++) {
            CGDisplayModeRef m = (CGDisplayModeRef)CFArrayGetValueAtIndex(arr, i);
            printf("%zux%zu %.0fHz %s\n",
                   CGDisplayModeGetPixelWidth(m), CGDisplayModeGetPixelHeight(m),
                   CGDisplayModeGetRefreshRate(m),
                   CGDisplayModeIsUsableForDesktopGUI(m) ? "ok" : "no");
        }
        if (arr) CFRelease(arr);
        return 0;
    }

    if (!strcmp(cmd, "set") && argc > 3) {
        size_t w = (size_t)atoi(argv[2]), h = (size_t)atoi(argv[3]);
        CFArrayRef arr = CGDisplayCopyAllDisplayModes(g_qemu, NULL);
        CFIndex c = arr ? CFArrayGetCount(arr) : 0;
        CGDisplayModeRef pick = NULL;
        for (CFIndex i = 0; i < c; i++) {
            CGDisplayModeRef m = (CGDisplayModeRef)CFArrayGetValueAtIndex(arr, i);
            if (CGDisplayModeGetPixelWidth(m) == w && CGDisplayModeGetPixelHeight(m) == h &&
                CGDisplayModeIsUsableForDesktopGUI(m)) { pick = m; break; }
        }
        if (!pick) { printf("{\"ok\":false,\"error\":\"mode not found\"}\n"); return 1; }
        CGDisplayConfigRef cfg = NULL;
        CGError err = CGBeginDisplayConfiguration(&cfg);
        if (!err) err = CGConfigureDisplayWithDisplayMode(cfg, g_qemu, pick, NULL);
        if (err) { CGCancelDisplayConfiguration(cfg); printf("{\"ok\":false,\"error\":\"cfg %d\"}\n", err); return 1; }
        err = CGCompleteDisplayConfiguration(cfg, kCGConfigureForSession);
        printf("{\"ok\":%s,\"op\":\"set\",\"w\":%zu,\"h\":%zu,\"err\":%d}\n",
               err ? "false" : "true", w, h, err);
        return err;
    }

    if (!strcmp(cmd, "layout")) {
        const char *which = argc > 2 ? argv[2] : "real";
        int rx = 0, qx = 0;
        if (!strcmp(which, "qemu")) { qx = 0; rx = (int)CGDisplayPixelsWide(g_qemu); }
        else { rx = 0; qx = (int)CGDisplayPixelsWide(g_real ? g_real : g_qemu); }
        CGDisplayConfigRef cfg = NULL;
        CGError err = CGBeginDisplayConfiguration(&cfg);
        if (!err && g_real) err = CGConfigureDisplayOrigin(cfg, g_real, rx, 0);
        if (!err) err = CGConfigureDisplayOrigin(cfg, g_qemu, qx, 0);
        if (err) { CGCancelDisplayConfiguration(cfg); printf("{\"ok\":false,\"error\":\"cfg %d\"}\n", err); return 1; }
        err = CGCompleteDisplayConfiguration(cfg, kCGConfigureForSession);
        printf("{\"ok\":%s,\"op\":\"layout\",\"primary\":\"%s\",\"err\":%d}\n",
               err ? "false" : "true", which, err);
        return err;
    }

    if (!strcmp(cmd, "mirror") || !strcmp(cmd, "unmirror")) {
        if (!g_real) { printf("{\"ok\":false,\"error\":\"need two displays\"}\n"); return 1; }
        CGDisplayConfigRef cfg = NULL;
        CGError err = CGBeginDisplayConfiguration(&cfg);
        if (!err) err = CGConfigureDisplayOrigin(cfg, g_real, 0, 0);
        if (!err) {
            if (!strcmp(cmd, "mirror")) err = CGConfigureDisplayMirrorOfDisplay(cfg, g_qemu, g_real);
            else err = CGConfigureDisplayMirrorOfDisplay(cfg, g_qemu, kCGNullDirectDisplay);
        }
        if (err) { CGCancelDisplayConfiguration(cfg); printf("{\"ok\":false,\"error\":\"cfg %d\"}\n", err); return 1; }
        err = CGCompleteDisplayConfiguration(cfg, kCGConfigureForSession);
        printf("{\"ok\":%s,\"op\":\"%s\",\"err\":%d}\n", err ? "false" : "true", cmd, err);
        return err;
    }

    printf("{\"ok\":false,\"error\":\"unknown command\"}\n");
    return 64;
}
