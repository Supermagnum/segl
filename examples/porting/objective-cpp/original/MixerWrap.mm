#import <Foundation/Foundation.h>
#include "mixer.h"

@interface MixerWrap : NSObject
- (NSInteger)mixA:(NSInteger)a b:(NSInteger)b error:(NSError **)error;
@end

@implementation MixerWrap
- (NSInteger)mixA:(NSInteger)a b:(NSInteger)b error:(NSError **)error
{
    int out = 0;
    if (mix_pair((int)a, (int)b, &out) != 0) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"Mixer" code:1 userInfo:nil];
        }
        return 0;
    }
    return out;
}
@end
