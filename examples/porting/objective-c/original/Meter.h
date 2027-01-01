#import <Foundation/Foundation.h>

@protocol Reading
- (NSInteger)read;
@end

@interface Meter : NSObject <Reading>
@property (nonatomic, assign) NSInteger value;
- (instancetype)initWithValue:(NSInteger)value;
- (BOOL)readInto:(NSInteger *)out error:(NSError **)error;
@end
