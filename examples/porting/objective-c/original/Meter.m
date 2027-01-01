#import "Meter.h"

@implementation Meter

- (instancetype)initWithValue:(NSInteger)value
{
    self = [super init];
    if (self) {
        _value = value;
    }
    return self;
}

- (NSInteger)read
{
    return self.value;
}

- (BOOL)readInto:(NSInteger *)out error:(NSError **)error
{
    if (out == NULL) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"Meter" code:1 userInfo:nil];
        }
        return NO;
    }
    *out = [self read];
    return YES;
}

@end

NSInteger read_or_zero(Meter *meter)
{
    return [meter read];
}
