#ifndef RMP_RESULT_H
#define RMP_RESULT_H

#include <stdio.h>
#include <unistd.h>

/*
 * Structured verdict for the Android app.
 *
 * The loader that dlopen()s this payload cannot learn a constructor's outcome:
 * a constructor returns void, so before this line existed the app could only
 * look at the loader's exit code and every payload failure surfaced as
 * "Payload result is missing" (non-retryable, so the retry button disappeared
 * even when the exploit had merely lost a race).
 *
 * The line is printed once, at the end of a run, as fixed key=value fields with
 * no ANSI escapes and no whitespace inside values. Parsed by
 * PayloadResultParser (app/.../domain/model/PayloadRunOutcome.kt), which also
 * requires success=1 to be reported as reason=OK and nothing else.
 */
#define RMP_RESULT_PREFIX "RMP_PAYLOAD_RESULT:v1"

/* PayloadReason values (keep the names in sync with the Kotlin enum). Only the
 * reasons this payload can actually produce are listed here. */
#define RMP_REASON_OK "OK"
#define RMP_REASON_SLIDE_STAGE_FAILED "SLIDE_STAGE_FAILED"
#define RMP_REASON_CFI_STAGE_FAILED "CFI_STAGE_FAILED"
#define RMP_REASON_NO_OBSERVED_EFFECT "NO_OBSERVED_EFFECT"
#define RMP_REASON_UNSAFE_STATE "UNSAFE_STATE"

/*
 * Exported symbol: the loader reads it with dlsym() right after dlopen() and
 * turns it into the process exit status, so a failed payload no longer exits 0.
 * Initialised to 1 so a run that returns before reporting counts as a failure.
 */
#define RMP_STATUS_SYMBOL "rmp_payload_status"
extern int rmp_payload_status;

static inline void rmp_emit_result(const char *reason, int success,
                                   int retryable, const char *stage,
                                   int attempts, const char *cleanup) {
  static int run_seq;
  run_seq++;
  printf(RMP_RESULT_PREFIX
         " run_id=%d-%d success=%d retryable=%d reason=%s stage=%s attempts=%d"
         " cleanup=%s\n",
         (int)getpid(), run_seq, success ? 1 : 0, retryable ? 1 : 0, reason,
         stage, attempts, cleanup);
  /* stdout may be a pipe into the app, so never leave the verdict buffered. */
  fflush(stdout);
}

#endif
