/* SPDX-License-Identifier: Apache-2.0 */
/* Host-only unit fixture. Run each interleaving in an independent test case.
 * The transport and cFE boundaries are stubs. The mutex and thread are real. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <pthread.h>
typedef uint32_t uint32;
enum { CFE_ES_RunStatus_APP_RUN, CFE_ES_RunStatus_APP_ERROR, EXIT_REQUEST, OS_SUCCESS };
enum Scenario { SUCCESS, CREATE_ERROR, BAD_EGRESS, BAD_INGRESS, BAD_COMMIT,
                STOP_PENDING, YIELD_ERROR, STOP_AFTER_JOIN, JOIN_ERROR };
static enum Scenario mode;
static unsigned attempts, exits, exit_code, closed_in, closed_out, published;
static bool quiescent, released;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;

/* Release the worker only after the main task observes it pending. */
static void release_worker(void)
{
    pthread_mutex_lock(&gate);
    released = true;
    pthread_cond_signal(&changed);
    pthread_mutex_unlock(&gate);
}

/* Hold initialization at the first backend step until the test yields. */
static bool RustBpNode_StartEgress(void)
{
    pthread_mutex_lock(&gate);
    while (!released)
        pthread_cond_wait(&changed, &gate);
    pthread_mutex_unlock(&gate);
    return mode != BAD_EGRESS;
}
#ifdef RUST_BPNODE_DELIVERY_MID
/* Simulate rejected duplex configuration. */
static bool RustBpNode_StartIngress(void) { return mode != BAD_INGRESS; }
/* Verify cleanup occurs after quiescence. */
static void RustBpNode_StopIngress(void) { assert(quiescent); ++closed_in; }
#endif
/* Count any attempt to reserve a restart discriminator after a refusal. */
static uint32 RustBpNode_AdvanceBootEra(void) { ++attempts; return mode == BAD_COMMIT ? 0 : 17; }
/* Verify lifecycle ordering on shutdown and refusal. */
static void RustBpNode_StopEgress(void) { assert(quiescent); ++closed_out; }
/* Issue a control request either during a write or just after completion. */
static bool CFE_ES_RunLoop(uint32 *status)
{
    if (mode == STOP_PENDING || (mode == STOP_AFTER_JOIN && quiescent))
    {
        *status = EXIT_REQUEST;
        return false;
    }
    return true;
}
/* Permit a real join, even when modeling a reported join failure. */
static int join_worker(pthread_t id, void **result)
{
    release_worker();
    assert(pthread_join(id, result) == 0);
    quiescent = true;
    return mode == JOIN_ERROR;
}
/* Inject creation failure before spawning any thread. */
static int launch(pthread_t *id, const pthread_attr_t *attr, void *(*fn)(void *), void *data)
{
    return mode == CREATE_ERROR ? 1 : pthread_create(id, attr, fn, data);
}
/* Keep the test independent of wall-clock delays. */
static int OS_TaskDelay(uint32 ms)
{
    assert(ms == 10);
    release_worker();
    sched_yield();
    return mode == YIELD_ERROR ? -1 : OS_SUCCESS;
}
/* Observe exit instead of terminating the test. */
static void CFE_ES_ExitApp(uint32 status) { ++exits; exit_code = status; }
/* Diagnostic text is checked independently in the live boot trials. */
static void CFE_ES_WriteToSysLog(const char *text) { (void)text; }

#define pthread_create launch
#define pthread_join join_worker
#include "worker.inc"
/* Treat reaching the first post-gate instruction as permission to dispatch. */
static void exercise(void)
{
    uint32 status = CFE_ES_RunStatus_APP_RUN;
#include "gate.inc"
    assert(quiescent && bootEra == 17);
    ++published;
}

/* Check one forced decision vector, including retained exit and cleanup state. */
static void trial(enum Scenario scenario, unsigned expected)
{
    mode = scenario;
    attempts = exits = exit_code = closed_in = closed_out = published = 0;
    quiescent = released = false;
    exercise();
    assert(published == (mode == SUCCESS));
    assert(exits == (mode != SUCCESS) && exit_code == expected);
    assert(attempts == (mode != CREATE_ERROR && mode != BAD_EGRESS && mode != BAD_INGRESS));
    assert(closed_out == (mode != SUCCESS && mode != CREATE_ERROR));
#ifdef RUST_BPNODE_DELIVERY_MID
    assert(closed_in == closed_out);
#endif
    printf("%u %u %u %u %u %u\n", mode, attempts, exits, exit_code, closed_in, published);
}

/* Run both check outcomes without varying production timeouts. */
int main(void)
{
    trial(SUCCESS, CFE_ES_RunStatus_APP_RUN);
    trial(CREATE_ERROR, CFE_ES_RunStatus_APP_ERROR);
    trial(BAD_EGRESS, CFE_ES_RunStatus_APP_ERROR);
#ifdef RUST_BPNODE_DELIVERY_MID
    trial(BAD_INGRESS, CFE_ES_RunStatus_APP_ERROR);
#endif
    trial(BAD_COMMIT, CFE_ES_RunStatus_APP_ERROR);
    trial(STOP_PENDING, EXIT_REQUEST);
    trial(YIELD_ERROR, CFE_ES_RunStatus_APP_ERROR);
    trial(STOP_AFTER_JOIN, EXIT_REQUEST);
    trial(JOIN_ERROR, CFE_ES_RunStatus_APP_ERROR);
    return 0;
}
