/* Pixel 11 series (cubs, grizzly, kodiak, yogi), stock CP4A.261205.008.A2 /
 * .B2. Derived from Google build 16583845 (kernel
 * 6.12.81-android16-6-gda51e9e59a3c-ab16583845-4k, sha256 5233770f...).
 * Symbols, allocation return sites and struct layouts: boot.img kernel,
 * kallsyms, BTF and disassembly. Do not reuse for another kernel build.
 */
#ifndef PIXEL_TIMER_OFFSETS_PIXEL11_H
#define PIXEL_TIMER_OFFSETS_PIXEL11_H
#define TARGET_RELEASE "6.12.81-android16-6-gda51e9e59a3c-ab16583845-4k"
#define TARGET_DEVICES { "cubs", "grizzly", "kodiak", "yogi" }
#define TARGET_LABEL "pixel11"
#define TARGET_KMI "android16-6.12"
#define PAGE 4096UL
/* Force posix_timers_cache slab growth while calibrating the linear-map base. */
#define TIMER_SLAB_PRIMER 8192
#define TIMER_CAL_TRACED 1024
#define TRACE_CPUS 8
/* alloc_posix_timer() -> kmem_cache_alloc_noprof(posix_timers_cache) return */
#define STATIC_TIMER_SITE 0xffffffc0802c85d8ULL
#define TIMER_ALLOC 0x100ULL
#define CRED_REQ 0xb8ULL
#define CRED_ALLOC 0xc0ULL
/* prepare_creds() -> kmem_cache_alloc_noprof(cred_jar) return */
#define CRED_SITE_STATIC 0xffffffc08014e030ULL
/* copy_process() -> kmem_cache_alloc_node_noprof(task_struct_cachep) return */
#define TASK_SITE_STATIC 0xffffffc0800c9d4cULL
/* Same 6.12 KASLR geometry as the other 6.12.81 profile (verified in
 * __pi_kaslr_early_init: range 0x1f1fc00000, return range/2 + (range*seed)>>64,
 * 2MB alignment, so the slide lies in [0xf8fe00000, 0x2eafa00000)). */
#define KASLR_MIN_SLIDE 0xf8fe00000ULL
#define KASLR_MAX_SLIDE 0x2eafa00000ULL
#define KASLR_SLIDE_ALIGN 0x1fffffULL
/* vendor_boot cmdline passes android_arch_task_struct_size=784 (0x310):
 * arch_task_struct_size = 0x1440 + 0x310 = 0x1750 (bytes_req; slab aligns
 * the 64-byte-aligned size up to 0x1780 for bytes_alloc). */
#define TASK_ALLOC_BYTES 0x1750ULL
#define OFF_TASK_CRED 0x900ULL
#define OFF_TASK_LOGINUID 0x9c0ULL
#define OFF_TQ_LEFTMOST_0 0x868ULL
#define OFF_TQ_LEFTMOST_1 0x880ULL
#define OFF_TQ_LEFTMOST_2 0x898ULL
#define CRED_UID_OFF 0x08ULL
#define CRED_SUID_OFF 0x10ULL
#define CRED_EUID_OFF 0x18ULL
/* 6.12 cred layout (usage is 8 bytes; caps and later fields shifted +8). */
#define OFF_CRED_CAP_INHERITABLE 0x30ULL
#define OFF_CRED_CAP_PERMITTED 0x38ULL
#define OFF_CRED_CAP_EFFECTIVE 0x40ULL
#define OFF_CRED_CAP_BSET 0x48ULL
#define OFF_CRED_CAP_AMBIENT 0x50ULL
#define OFF_CRED_SECURITY 0x80ULL
#define OFF_CRED_USER 0x88ULL
#define OFF_CRED_USER_NS 0x90ULL
#define OFF_CRED_UCOUNTS 0x98ULL
#define OFF_CRED_GROUP_INFO 0xa0ULL
#define SELINUX_STATE_STATIC 0xffffffc0828db9a8ULL
/* Same neighbourhood as 6.1: avc_latest_notif_update.notif_lock at -8,
 * enforcing at +0, initialized at +1 (survives the 8-byte zero at -7). */
#define SELINUX_ENFORCE_ZAP (SELINUX_STATE_STATIC - 7ULL)
#define PANIC_ON_WARN_STATIC 0xffffffc08262ade0ULL
#define ROOT_USER_STATIC 0xffffffc082652348ULL
#define INIT_USER_NS_STATIC 0xffffffc0826520d0ULL
#define INIT_UCOUNTS_STATIC 0xffffffc082653ce0ULL
#define INIT_GROUPS_STATIC 0xffffffc082653810ULL
/* On 6.12 landlock (8-byte cred blob) is the first LSM with a cred blob in
 * the active LSM order, so SELinux's task_security_struct starts at +0x8. */
#define SELINUX_BLOB_OFF 0x8ULL
#define SELINUX_SID_KERNEL 1U
#define FULLCAP 0x1ffffffffffULL
#endif
