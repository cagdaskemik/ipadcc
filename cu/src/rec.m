// rec: the one SoX command that Claude Code's voice mode runs on macOS:
//   rec ... -t raw -r 16000 -e signed -b 16 -c 1 -
// Also installed as "sox", because Claude Code looks for the recorder with "sox --version". Both are in a folder that
// only Claude Code has in its PATH, so a real SoX can be installed as well. Writes signed 16-bit little-endian PCM to
// stdout until it is stopped. It records only while the red sign is on the screen.
#import "hud.h"
#import "cu.h"
#import <AVFAudio/AVFAudio.h>
#import <AudioToolbox/AudioToolbox.h>
#include <notify.h>
#include <signal.h>
#include <unistd.h>

#define MAX_SECONDS 600

static AudioQueueRef g_q;
static size_t g_bytes;
static double g_perSecond = 16000;   // samples, all channels together
static int g_peak;

// Posts a notification after at least 0.4 s of speech and then 2.5 s without. Speech is what is clearly louder than the
// room, whose level is measured continuously.
static void listenForPause(const int16_t *s, size_t n) {
    static double room = 400, spoken, quiet;
    double sum = 0, dt = n / g_perSecond;
    for (size_t i = 0; i < n; i++) sum += (double)s[i] * s[i];
    double level = n ? sqrt(sum / n) : 0;
    if (level > MAX(room * 3, 250)) {
        spoken += dt;
        quiet = 0;
    } else
        quiet += dt;
    room = level < room ? room * 0.7 + level * 0.3 : MIN(room * (1 + 0.15 * dt), 2000);
    if (spoken > 0.4 && quiet > 2.5) {
        spoken = quiet = 0;
        notify_post(CU_PAUSE_NOTE);
    }
}

// One line per recording in the action log: length, level, errors. Never audio or words.
static void note(NSString *s) {
    FILE *f = fopen(CU_LOG_FILE, "a");
    if (!f) return;
    char t[32];
    time_t now = time(NULL);
    strftime(t, sizeof t, "%F %T", localtime(&now));
    fprintf(f, "%s [%d] rec: %s\n", t, getpid(), s.UTF8String);
    fclose(f);
}

static void quit(int rc) {
    if (g_q) {
        AudioQueueStop(g_q, true);
        note([NSString stringWithFormat:@"mic closed, %zu bytes, peak %d", g_bytes, g_peak]);
    }
    [AVAudioSession.sharedInstance setActive:NO
                                 withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation
                                       error:NULL];
    cu_hud_off();
    cu_tell(CU_REC_NOTE, 0);
    exit(rc);
}

static BOOL emit(const void *p, size_t n) {
    while (n) {
        ssize_t w = write(1, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return NO;
        p = (const char *)p + w;
        n -= (size_t)w;
    }
    return YES;
}

static void onBuffer(void *u, AudioQueueRef q, AudioQueueBufferRef b, const AudioTimeStamp *t, UInt32 np,
                     const AudioStreamPacketDescription *d) {
    g_bytes += b->mAudioDataByteSize;
    for (UInt32 i = 0; i < b->mAudioDataByteSize / 2; i++)
        g_peak = MAX(g_peak, abs(((const int16_t *)b->mAudioData)[i]));
    listenForPause(b->mAudioData, b->mAudioDataByteSize / 2);
    if (!emit(b->mAudioData, b->mAudioDataByteSize)) {
        dispatch_async(dispatch_get_main_queue(), ^{ quit(0); });
        return;
    }
    AudioQueueEnqueueBuffer(q, b, 0, NULL);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        double rate = 16000;
        int ch = 1, bits = 16;
        BOOL asSox = [@(argv[0]).lastPathComponent isEqualToString:@"sox"], dev = NO;
        for (int i = 1; i < argc; i++) {
            NSString *a = @(argv[i]), *v = i + 1 < argc ? @(argv[i + 1]) : @"";
            if ([a isEqualToString:@"--version"]) {
                if (!cu_self()) {
                    fputs("rec: ipadcu, which shows the microphone sign, is missing\n", stderr);
                    return 1;
                }
                puts("rec: SoX v14.4.2 (ipadcc, iOS AudioQueue)");
                return 0;
            }
            if ([a isEqualToString:@"-r"]) {
                rate = [v hasSuffix:@"k"] ? v.doubleValue * 1000 : v.doubleValue;
                i++;
            } else if ([a isEqualToString:@"-c"]) {
                ch = v.intValue;
                i++;
            } else if ([a isEqualToString:@"-b"]) {
                bits = v.intValue;
                i++;
            } else if ([a isEqualToString:@"-t"] || [a isEqualToString:@"-e"] || [a isEqualToString:@"--buffer"])
                i++;
            else if ([a isEqualToString:@"-d"])
                dev = YES;
            else if ([a isEqualToString:@"silence"])
                break;   // silence options: Claude Code detects silence by itself
        }
        if (asSox && !dev) {   // converting a file needs the real SoX
            execv("/var/jb/usr/bin/sox", argv);
            fputs("sox: this is only the recorder for Claude Code (ipadcc); it does not convert files\n", stderr);
            return 2;
        }
        if (bits != 16 || ch < 1 || ch > 2 || rate < 8000 || rate > 48000) {
            fputs("rec: only 16-bit PCM, 1-2 channels, 8-48 kHz\n", stderr);
            return 2;
        }
        g_perSecond = rate * ch;
        signal(SIGPIPE, SIG_IGN);
        static dispatch_source_t src[3];
        int sigs[3] = {SIGTERM, SIGINT, SIGHUP};
        for (int i = 0; i < 3; i++) {
            signal(sigs[i], SIG_IGN);
            src[i] = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)sigs[i], 0,
                                            dispatch_get_main_queue());
            dispatch_source_set_event_handler(src[i], ^{ quit(0); });
            dispatch_resume(src[i]);
        }

        // Tests: play a raw file at real-time speed instead of opening the microphone.
        const char *file = getenv("IPADCC_REC_FILE");
        if (file) {
            FILE *f = fopen(file, "r");
            if (!f) {
                perror(file);
                return 2;
            }
            cu_tell(CU_REC_NOTE, (uint64_t)getpid());   // the mic button turns red
            [NSThread detachNewThreadWithBlock:^{
                char buf[3200];
                size_t n;
                while ((n = fread(buf, 1, sizeof buf, f)) > 0 && emit(buf, n)) {
                    listenForPause((int16_t *)buf, n / 2);
                    usleep((useconds_t)(n * 1e6 / (rate * ch * 2)));
                }
                memset(buf, 0, sizeof buf);
                while (emit(buf, sizeof buf)) {
                    listenForPause((int16_t *)buf, sizeof buf / 2);
                    usleep(100000);
                }   // after its end: silence
                dispatch_async(dispatch_get_main_queue(), ^{ quit(0); });
            }];
            dispatch_main();
        }

        if (!cu_hud_send(
                @"mic", cu_tr(@"Microphone is on: Claude Code is listening", @"Mikrofon açık: Claude Code dinliyor"))) {
            fputs("rec: cannot show the microphone sign, not recording\n", stderr);
            return 1;
        }
        NSError *e = nil;
        AVAudioSession *s = AVAudioSession.sharedInstance;
        if (![s setCategory:AVAudioSessionCategoryPlayAndRecord
                       mode:AVAudioSessionModeDefault
                    options:AVAudioSessionCategoryOptionMixWithOthers | AVAudioSessionCategoryOptionAllowBluetooth
                      error:&e] ||
            ![s setActive:YES error:&e]) {
            fprintf(stderr, "rec: audio session: %s\n", e.localizedDescription.UTF8String);
            note([NSString stringWithFormat:@"audio session: %@ %ld", e.localizedDescription, (long)e.code]);
            quit(1);
        }
        AudioStreamBasicDescription d = {.mSampleRate = rate,
                                         .mFormatID = kAudioFormatLinearPCM,
                                         .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
                                         .mFramesPerPacket = 1,
                                         .mChannelsPerFrame = (UInt32)ch,
                                         .mBitsPerChannel = 16,
                                         .mBytesPerFrame = (UInt32)ch * 2,
                                         .mBytesPerPacket = (UInt32)ch * 2};
        OSStatus r = AudioQueueNewInput(&d, onBuffer, NULL, NULL, NULL, 0, &g_q);
        for (int i = 0; !r && i < 4; i++) {
            AudioQueueBufferRef b;
            r = AudioQueueAllocateBuffer(g_q, (UInt32)(rate * ch * 2 * 0.05), &b);   // 50 ms
            if (!r) r = AudioQueueEnqueueBuffer(g_q, b, 0, NULL);
        }
        if (!r) r = AudioQueueStart(g_q, NULL);
        if (r) {
            fprintf(stderr, "rec: cannot open the microphone (%d)\n", (int)r);
            note([NSString stringWithFormat:@"cannot open the microphone (%d)", (int)r]);
            quit(1);
        }
        note(@"mic open");
        cu_tell(CU_REC_NOTE, (uint64_t)getpid());   // the mic button turns red
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, MAX_SECONDS * NSEC_PER_SEC), dispatch_get_main_queue(),
                       ^{ quit(0); });
        dispatch_main();
    }
}
