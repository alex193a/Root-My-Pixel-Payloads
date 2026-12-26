/* Pixel 10a (stallion), stock CP4A.261205.008.B4. Derived from Google build
 * 16585500. Core kernel addresses and layouts match the Pixel 9 profile (same
 * 6.1.172 core; the image differs only in unrelated init/rodata content), so
 * this profile reuses offsets_pixel9.h with its own identity.
 */
#ifndef PIXEL_TIMER_OFFSETS_STALLION_H
#define PIXEL_TIMER_OFFSETS_STALLION_H
#define TARGET_RELEASE "6.1.172-android14-11-g7275f8d02a81-ab16585500"
#define TARGET_DEVICE "stallion"
#define TARGET_DEVICES { "stallion" }
#define TARGET_LABEL "stallion"
#include "offsets_pixel9.h"
#endif
