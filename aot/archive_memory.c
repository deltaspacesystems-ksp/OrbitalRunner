/* Private emulator support for clang-generated structure copies. */
typedef unsigned char Byte;
void *memcpy(void *dst, const void *src, __SIZE_TYPE__ n) {
    for (__SIZE_TYPE__ i=0;i<n;i++) ((Byte*)dst)[i]=((const Byte*)src)[i];
    return dst;
}
void *memset(void *dst, int value, __SIZE_TYPE__ n) {
    for (__SIZE_TYPE__ i=0;i<n;i++) ((Byte*)dst)[i]=(Byte)value;
    return dst;
}
