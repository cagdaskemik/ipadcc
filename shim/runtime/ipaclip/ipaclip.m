/* ipaclip: the iOS pasteboard for libccshim's NSPasteboard stand-in (shim/runtime/ipa_pasteboard.c).
 *   ipaclip count          changeCount, decimal
 *   ipaclip types          types of the pasteboard's items, one per line; "public.png" is added
 *                          when UIKit holds an image under none of the image types Bun reads
 *   ipaclip data <type>    raw bytes of <type> (first item that has it) on stdout; exit 1 if none.
 *                          public.png with no such data but an image present: PNG from UIImage.
 * Needs com.apple.Pasteboard.paste-unchecked and com.apple.Pasteboard.background-access (ents.plist):
 * without them pasted refuses a process that is not a foreground app. Built by tools/port.py.
 */
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <stdio.h>
#include <unistd.h>

static NSArray<NSString *> *bunTypes(void)
{
    return @[ @"public.png", @"public.jpeg", @"org.webmproject.webp", @"public.heic", @"public.avif",
              @"public.heif", @"com.compuserve.gif", @"com.microsoft.bmp", @"public.tiff" ];
}

static int writeAll(NSData *d)
{
    const uint8_t *p = d.bytes;
    size_t n = d.length;
    while (n) {
        ssize_t w = write(1, p, n);
        if (w <= 0) return 1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

int main(int argc, char **argv)
{
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "usage: ipaclip count | types | data <type>\n");
            return 2;
        }
        UIPasteboard *pb = [UIPasteboard generalPasteboard];
        if (!strcmp(argv[1], "count")) {
            printf("%ld\n", (long)pb.changeCount);
            return 0;
        }
        if (!strcmp(argv[1], "types")) {
            NSMutableOrderedSet<NSString *> *all = [NSMutableOrderedSet orderedSet];
            NSArray<NSArray<NSString *> *> *perItem = [pb pasteboardTypesForItemSet:nil];
            for (NSArray<NSString *> *item in perItem ?: @[]) [all addObjectsFromArray:item];
            BOOL any = NO;
            for (NSString *t in bunTypes()) any |= [all containsObject:t];
            if (!any && pb.hasImages) [all addObject:@"public.png"];
            for (NSString *t in all) printf("%s\n", t.UTF8String);
            return 0;
        }
        if (!strcmp(argv[1], "data") && argc > 2) {
            NSString *type = @(argv[2]);
            NSData *d = nil;
            NSIndexSet *items = [pb itemSetWithPasteboardTypes:@[ type ]];
            if (items.count) {
                NSArray *vals = [pb dataForPasteboardType:type inItemSet:items];
                id v = vals.firstObject;
                if ([v isKindOfClass:[NSData class]]) d = v;
            }
            if (!d.length && [type isEqualToString:@"public.png"] && pb.hasImages) {
                UIImage *img = pb.image;
                if (img) d = UIImagePNGRepresentation(img);
            }
            if (!d.length) return 1;
            return writeAll(d);
        }
        fprintf(stderr, "ipaclip: unknown command\n");
        return 2;
    }
}
