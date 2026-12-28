/* cenv/include/math.h: written by hand for the 32-bit target of the port. Constants and layouts follow macOS. */
#pragma once
typedef float float_t;
typedef double double_t;
#define HUGE_VAL __builtin_huge_val()
#define HUGE_VALF __builtin_huge_valf()
#define INFINITY __builtin_inff()
#define NAN __builtin_nanf("")
#define FP_NAN 1
#define FP_INFINITE 2
#define FP_ZERO 3
#define FP_NORMAL 4
#define FP_SUBNORMAL 5
#define MATH_ERRNO 1
#define MATH_ERREXCEPT 2
#define math_errhandling 2
#define FP_ILOGB0 (-2147483647 - 1)
#define FP_ILOGBNAN (-2147483647 - 1)
/* Every float is also a double with the same class and sign, so one function each is enough. */
int __fpclassifyd(double); int __isfinited(double); int __isinfd(double); int __isnand(double); int __isnormald(double); int __signbitd(double);
#define fpclassify(x) __fpclassifyd((double)(x))
#define isfinite(x) __isfinited((double)(x))
#define isinf(x) __isinfd((double)(x))
#define isnan(x) __isnand((double)(x))
#define isnormal(x) __isnormald((double)(x))
#define signbit(x) __signbitd((double)(x))
#define isgreater(x, y) ((x) > (y))
#define isless(x, y) ((x) < (y))
#define isunordered(x, y) (isnan(x) || isnan(y))
#define M_E 2.71828182845904523536028747135266250
#define M_LOG2E 1.44269504088896340735992468100189214
#define M_LOG10E 0.434294481903251827651128918916605082
#define M_LN2 0.693147180559945309417232121458176568
#define M_LN10 2.30258509299404568401799145468436421
#define M_PI 3.14159265358979323846264338327950288
#define M_PI_2 1.57079632679489661923132169163975144
#define M_PI_4 0.785398163397448309615660845819875721
#define M_1_PI 0.318309886183790671537767526745028724
#define M_2_PI 0.636619772367581343075535053490057448
#define M_2_SQRTPI 1.12837916709551257389615890312154517
#define M_SQRT2 1.41421356237309504880168872420969808
#define M_SQRT1_2 0.707106781186547524400844362104849039
#define MAXFLOAT 0x1.fffffep+127f
double acos(double); float acosf(float);
double asin(double); float asinf(float);
double atan(double); float atanf(float);
double cos(double); float cosf(float);
double sin(double); float sinf(float);
double tan(double); float tanf(float);
double cosh(double); float coshf(float);
double sinh(double); float sinhf(float);
double tanh(double); float tanhf(float);
double acosh(double); float acoshf(float);
double asinh(double); float asinhf(float);
double atanh(double); float atanhf(float);
double exp(double); float expf(float);
double exp2(double); float exp2f(float);
double expm1(double); float expm1f(float);
double log(double); float logf(float);
double log10(double); float log10f(float);
double log2(double); float log2f(float);
double log1p(double); float log1pf(float);
double logb(double); float logbf(float);
double sqrt(double); float sqrtf(float);
double cbrt(double); float cbrtf(float);
double fabs(double); float fabsf(float);
double erf(double); float erff(float);
double erfc(double); float erfcf(float);
double lgamma(double); float lgammaf(float);
double tgamma(double); float tgammaf(float);
double ceil(double); float ceilf(float);
double floor(double); float floorf(float);
double nearbyint(double); float nearbyintf(float);
double rint(double); float rintf(float);
double round(double); float roundf(float);
double trunc(double); float truncf(float);
double atan2(double, double); float atan2f(float, float);
double pow(double, double); float powf(float, float);
double hypot(double, double); float hypotf(float, float);
double fmod(double, double); float fmodf(float, float);
double remainder(double, double); float remainderf(float, float);
double copysign(double, double); float copysignf(float, float);
double nextafter(double, double); float nextafterf(float, float);
double fdim(double, double); float fdimf(float, float);
double fmax(double, double); float fmaxf(float, float);
double fmin(double, double); float fminf(float, float);
double frexp(double, int *); float frexpf(float, int *);
double ldexp(double, int); float ldexpf(float, int);
double scalbn(double, int); float scalbnf(float, int);
double scalbln(double, long);
double modf(double, double *); float modff(float, float *);
int ilogb(double); int ilogbf(float);
long lrint(double); long lrintf(float); long long llrint(double); long long llrintf(float);
long lround(double); long lroundf(float); long long llround(double); long long llroundf(float);
double fma(double, double, double); float fmaf(float, float, float);
double nan(const char *); float nanf(const char *);
double j0(double); double j1(double); double y0(double); double y1(double);
extern int signgam;
/* On Apple silicon long double is double: treat these as the double functions, and the type as an 8-byte double. */
long double floorl(long double); long double ceill(long double); long double fabsl(long double); long double fmodl(long double, long double);
long double powl(long double, long double); long double frexpl(long double, int *); long double ldexpl(long double, int); long double sqrtl(long double);
long double modfl(long double, long double *); long double roundl(long double); long double truncl(long double); long double log10l(long double);
