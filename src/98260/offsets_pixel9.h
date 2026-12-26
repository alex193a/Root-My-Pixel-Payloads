/* Pixel 9 series (tegu/tokay/caiman/komodo/comet), stock CP4A.261205.008.B2.
 * All five devices ship the same GKI kernel image (build 16614533, sha256
 * 3e6c9d95...), so one profile serves the whole family.
 * Symbols, allocation return sites and struct layouts: boot.img kernel,
 * kallsyms, BTF and disassembly. Do not reuse for another kernel build.
 */
#ifndef PIXEL_TIMER_OFFSETS_PIXEL9_H
#define PIXEL_TIMER_OFFSETS_PIXEL9_H
/* Identity macros may be pre-defined by wrappers (stallion). */
#ifndef TARGET_RELEASE
#define TARGET_RELEASE "6.1.172-android14-11-g685790ab5382-ab16614533"
#endif
#ifndef TARGET_DEVICE
#define TARGET_DEVICE "tegu"
#endif
#ifndef TARGET_DEVICES
#define TARGET_DEVICES { "tegu", "tokay", "caiman", "komodo", "comet" }
#endif
#ifndef TARGET_LABEL
#define TARGET_LABEL "pixel9"
#endif
#define TARGET_KMI "android14-6.1"
#define PAGE 4096UL
/* Tensor G4: 8 CPUs (husky's Tensor G3 has 9). */
#define TRACE_CPUS 8
#define STATIC_TIMER_SITE 0xffffffc008192f9cULL
#define TIMER_ALLOC 0x108ULL
#define CRED_REQ 0xb0ULL
#define CRED_ALLOC 0xc0ULL
#define CRED_SITE_STATIC 0xffffffc0080e4b68ULL
#define TASK_SITE_STATIC 0xffffffc0080aba1cULL
/* KASLR (CONFIG_ARM64_VA_BITS_39): same compute as husky — the seed is
 * (rnd & 0x1fffffffff) + 2^36 and __primary_switch rounds it down to a 2MB
 * boundary, so the runtime slide lies in [2^36, 3*2^36). Verified in this
 * kernel's __pi_kaslr_early_init and __primary_switch. */
#define KASLR_MIN_SLIDE 0x1000000000ULL
#define KASLR_MAX_SLIDE 0x3000000000ULL
#define KASLR_SLIDE_ALIGN 0x1fffffULL
/* The Pixel 9 family vendor_boot cmdline passes
 * android_arch_task_struct_size=784 (0x310), so
 * task_struct_vendor_size_setup() raises arch_task_struct_size from 0x12c0
 * to 0x15d0.  That is the cache object_size (bytes_req); the slab
 * bytes_alloc rounds it up to 0x1600. */
#define TASK_ALLOC_BYTES 0x15d0ULL
#define OFF_TASK_CRED 0x838ULL
#define OFF_TASK_LOGINUID 0x8f8ULL
#define OFF_TQ_LEFTMOST_0 0x7a0ULL
#define OFF_TQ_LEFTMOST_1 0x7b8ULL
#define OFF_TQ_LEFTMOST_2 0x7d0ULL
#define CRED_UID_OFF 4ULL
#define CRED_SUID_OFF 0x0cULL
#define CRED_EUID_OFF 0x14ULL
#define OFF_CRED_CAP_INHERITABLE 0x28ULL
#define OFF_CRED_CAP_PERMITTED 0x30ULL
#define OFF_CRED_CAP_EFFECTIVE 0x38ULL
#define OFF_CRED_CAP_BSET 0x40ULL
#define OFF_CRED_CAP_AMBIENT 0x48ULL
#define OFF_CRED_SECURITY 0x78ULL
#define OFF_CRED_USER 0x80ULL
#define OFF_CRED_USER_NS 0x88ULL
#define OFF_CRED_UCOUNTS 0x90ULL
#define OFF_CRED_GROUP_INFO 0x98ULL
#define SELINUX_STATE_STATIC 0xffffffc00a27c848ULL
/* Same selinux_state layout as husky: avc_latest_notif_update.notif_lock is
 * at -8, enforcing at +0, and initialized at +2 must survive the 8-byte zero
 * write that starts at -7. */
#define SELINUX_ENFORCE_ZAP (SELINUX_STATE_STATIC - 7ULL)
#define PANIC_ON_WARN_STATIC 0xffffffc00a02ac0cULL
#define ROOT_USER_STATIC 0xffffffc00a0505c0ULL
#define INIT_USER_NS_STATIC 0xffffffc00a050330ULL
#define INIT_UCOUNTS_STATIC 0xffffffc00a051e48ULL
#define INIT_GROUPS_STATIC 0xffffffc00a0518e0ULL
#define SELINUX_BLOB_OFF 0ULL
#define SELINUX_SID_KERNEL 1U
#define FULLCAP 0x1ffffffffffULL
#endif
