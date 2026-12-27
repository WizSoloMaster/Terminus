#ifndef KRW_REMOTECALL_OFFSETS_24B119_H
#define KRW_REMOTECALL_OFFSETS_24B119_H

#include <stdint.h>

/* Reuse the KRWRemoteCallOffsets layout/typedef from the 24B156 table. */
#include "offsets_24b156.h"

/*
 * iPhone15,2 / 24B119 only.
 *
 * Every field below was measured in the exact 24B119 full-fileset
 * kernelcache (kernel UUID BF54DCA7-2727-3158-BA26-0AADDD2788DE):
 *
 *   task.threads/thread.task_threads/t_tro/thread_ro links:
 *     proven live by the KERNEL PEEK run on 2026-12-27 09:37.
 *   thread.ast 0x42c / machine.cpuDatap 0x1b8 / cpu_pending_ast 0x4c:
 *     thread_ast_set + ast_propagate disassembly (ldset #0x1000 at
 *     thread+0x42c, then ldr x8,[tpidr_el1,#0x1b8]; ldr w10,[x8,#0x4c]).
 *   thread.mach_exc_info 0x3b0 (os_reason@+0, type@+4, code@+8, subcode@+0x10):
 *     exception_deliver-style function at 0xfffffff00a2505c0 stores
 *     [x19,#0x3b0]/[#0x3b4]/[#0x3b8]/[#0x3c0] then ldset 0x1000 at +0x42c.
 *   task.exc_guard 0x614: guard delivery loop at 0xfffffff00a1cbab0 does
 *     cas w12,w10,[x21,#0x614] with the MP_DELIVER (0x10) bit; task fork
 *     copies [x22,#0x614] -> [x19,#0x614] at 0xfffffff00a23cd2c.
 *   kernproc 0xfffffff007c6f380: static pointer slot loaded by proc_find's
 *     PID-0 path (e.g. 0xfffffff00a1cbf4c: adrp x8,...; ldr x0,[x8,#0x380]).
 *
 * Runtime-discovered by the read-only preflight and not hardcoded here:
 *   proc.p_comm (candidate 0x55c), allproc (derived from kernproc's
 *   predecessor: launchd.p_list.le_prev == &allproc.lh_first), and the
 *   vm_map.pmap / pmap.ttep pointers (candidate 0x58 / 0x08).
 */
static const KRWRemoteCallOffsets kKRWRemoteCallOffsets24B119 = {
    /* allproc is derived at runtime for this target (see preflight.m). */
    .allproc = 0,
    /* static kernproc pointer slot (verified live by KERNEL PEEK). */
    .kernproc = 0xfffffff007c6f380ULL,

    .proc_list_next = 0x0,
    .proc_list_prev = 0x8,
    .proc_proc_ro = 0x18,
    .proc_pid = 0x60,
    .proc_ro_task = 0x8,

    .task_map = 0x28,
    .task_threads = 0x50,
    .task_itk_space = 0x310,
    /* live preflight 2026-12-27 10:00: task+0x318 is task_tokens (signed
     * pointer to task_token_data; task_pid() reads tc_pid at +0x18); the
     * bsd_info_ro back-pointer was found by scanning at task+0x3c8. */
    .task_bsd_info_ro = 0x3c8,
    .task_exc_guard = 0x614,

    .thread_task_threads = 0x400,
    .thread_t_tro = 0x410,
    .thread_options = 0xc8,
    .thread_ast = 0x42c,
    .thread_mutex = 0x430,
    .thread_mach_exc_info = 0x3b0,
    .thread_ro_proc = 0x18,
    .thread_ro_task = 0x28,

    .ipc_space_table = 0x48,
    .ipc_entry_object = 0x0,
    .ipc_port_kobject = 0x50,
    .ipc_entry_size = 0x18,
};

#endif
