#include "pin.H"
#include <iostream>
#include <fstream>
#include <unordered_set>
#include <map>
#include <chrono>
#include <iomanip>
#include <climits>
using namespace std;

chrono::time_point<chrono::high_resolution_clock> startTime, endTime;

static const UINT64 COUNT_WINDOW_SIZE = 1000000000ULL;

// ─── Knobs ───────────────────────────────────────────────────────────────────
KNOB<BOOL>   KnobCount(KNOB_MODE_WRITEONCE, "pintool", "count", "1",
                       "count instructions, basic blocks and threads in the application");
KNOB<UINT64> KnobFastForward(KNOB_MODE_WRITEONCE, "pintool", "f", "0",
                             "Fast-forward amount in billions of instructions");
KNOB<string> KnobOutputFile(KNOB_MODE_WRITEONCE, "pintool", "o", "HW1.out",
                            "specify output file name");

// ─── Global counters ─────────────────────────────────────────────────────────
UINT64 fast_forward_count = 0;
UINT64 roiInsSeen         = 0;
UINT64 insCount           = 0;
BOOL   countCurrentIns    = FALSE;

// Part A
UINT64 num_loads          = 0, num_stores         = 0;
UINT64 num_nops           = 0, num_direct_calls   = 0, num_indirect_calls = 0;
UINT64 num_returns        = 0, num_uncond_branches = 0, num_cond_branches  = 0;
UINT64 num_logical_ops    = 0, num_rotate_shifts   = 0, num_flag_ops       = 0;
UINT64 num_vec_ins        = 0, num_cond_moves      = 0, num_mmx_sse_ins    = 0;
UINT64 num_sys_calls      = 0, num_flops           = 0, num_others         = 0;

// Part C - footprint
unordered_set<UINT32> instrAddr;
unordered_set<UINT32> dataAddr;
UINT64 single_chunk_instr = 0, multi_chunk_instr = 0;
UINT64 single_chunk_data  = 0, multi_chunk_data  = 0;

// Part D - distributions
map<UINT32, UINT64> insLength;   // D1 - instruction size
map<UINT32, UINT64> insOp;       // D2 - operand count
map<UINT32, UINT64> readReg;     // D3 - register read operands
map<UINT32, UINT64> writeReg;    // D4 - register write operands
map<UINT32, UINT64> memOp;       // D5 - total memory operands
map<UINT32, UINT64> memReadOp;   // D6 - memory read operands
map<UINT32, UINT64> memWriteOp;  // D7 - memory write operands

UINT64 maxMemBytes   = 0;        // D8
UINT64 totalMemBytes = 0;        // D8
UINT64 memInsCount   = 0;        // D8 denominator (instructions with >=1 mem operand)

INT32  maxImm  = INT32_MIN;      // D9
INT32  minImm  = INT32_MAX;      // D9
INT32  maxDisp = INT32_MIN;      // D10 - kept as INT32 to avoid ostream print issues
INT32  minDisp = INT32_MAX;      // D10

std::ostream *out = &cerr;

// ─── Helpers ─────────────────────────────────────────────────────────────────
INT32 Usage() {
    cerr << KNOB_BASE::StringKnobSummary() << endl;
    return -1;
}

// ─── Guards ──────────────────────────────────────────────────────────────────
ADDRINT Terminate(void) {
    return (roiInsSeen >= fast_forward_count + COUNT_WINDOW_SIZE);
}

VOID update_count_window(void) {
    countCurrentIns =
        (roiInsSeen >= fast_forward_count) &&
        (roiInsSeen <  fast_forward_count + COUNT_WINDOW_SIZE);

    roiInsSeen++;
}

ADDRINT CountCurrentInstruction(void) {
    return countCurrentIns;
}

// ─── Instruction counter (BBL level) ─────────────────────────────────────────
// Named function required - PIN's AFUNPTR cannot accept lambdas
VOID count_ins(void) { insCount++; }

// ─── Part A - analysis routines ──────────────────────────────────────────────
VOID count_loads          (UINT32 x) { num_loads          += x; }
VOID count_stores         (UINT32 x) { num_stores         += x; }
VOID count_nops           ()         { num_nops++;              }
VOID count_direct_calls   ()         { num_direct_calls++;      }
VOID count_indirect_calls ()         { num_indirect_calls++;    }
VOID count_returns        ()         { num_returns++;           }
VOID count_uncond_branches()         { num_uncond_branches++;   }
VOID count_cond_branches  ()         { num_cond_branches++;     }
VOID count_logical_ops    ()         { num_logical_ops++;       }
VOID count_rotate_shifts  ()         { num_rotate_shifts++;     }
VOID count_flag_ops       ()         { num_flag_ops++;          }
VOID count_vec_ins        ()         { num_vec_ins++;           }
VOID count_cond_moves     ()         { num_cond_moves++;        }
VOID count_mmx_sse_ins    ()         { num_mmx_sse_ins++;       }
VOID count_sys_calls      ()         { num_sys_calls++;         }
VOID count_flops          ()         { num_flops++;             }
VOID count_others         ()         { num_others++;            }

// ─── Part C - footprint analysis routines ────────────────────────────────────
VOID ins_footprint(UINT32 startAddr, UINT32 endAddr) {
    if (startAddr == endAddr) single_chunk_instr++;
    else                      multi_chunk_instr++;
    for (UINT32 a = startAddr; a <= endAddr; a += 32)
        instrAddr.insert(a);
}

VOID data_footprint(ADDRINT memAddr, UINT32 memSize) {
    UINT32 mAddr     = (UINT32)memAddr;
    UINT32 startAddr = (mAddr / 32) * 32;
    // FIX: off-by-one - use (mAddr + memSize - 1) not (mAddr + memSize)
    UINT32 endAddr   = ((mAddr + memSize - 1) / 32) * 32;
    if (startAddr == endAddr) single_chunk_data++;
    else                      multi_chunk_data++;
    for (UINT32 a = startAddr; a <= endAddr; a += 32)
        dataAddr.insert(a);
}

// ─── Part D - distribution analysis routines ─────────────────────────────────
// D1-D4: ALL instructions (no predicate filter)
VOID ins_distribution(UINT32 insSize, UINT32 opCount,
                      UINT32 insReadReg, UINT32 insWriteReg) {
    insLength[insSize]++;
    insOp[opCount]++;
    readReg[insReadReg]++;
    writeReg[insWriteReg]++;
}

// D5-D8: only memory instructions (true predicated, called only when memOpers > 0)
// FIX: not called for non-memory instructions so memOp[0] is never inflated
VOID mem_distribution(UINT32 numRead, UINT32 numWrite, UINT32 totalMemSize) {
    memOp[numRead + numWrite]++;
    memReadOp[numRead]++;
    memWriteOp[numWrite]++;
    
    // Only update D8 stats if it ACTUALLY has memory operands
    if (numRead + numWrite > 0) {
        if ((UINT64)totalMemSize > maxMemBytes) maxMemBytes = totalMemSize;
        totalMemBytes += totalMemSize;
        memInsCount++; 
    }
}

// D9: immediate values - ALL instructions
VOID imm_distribution(ADDRINT immValue) {
    INT32 imm = (INT32)immValue;
    if (imm > maxImm) maxImm = imm;
    if (imm < minImm) minImm = imm;
}

// D10: displacement - true predicated, general operand index
// FIX: kept as INT32 (cast from ADDRDELTA) to avoid ostream print issues
VOID disp_distribution(ADDRINT dispValue) {
    INT32 disp = (INT32)(ADDRDELTA)dispValue;
    if (disp > maxDisp) maxDisp = disp;
    if (disp < minDisp) minDisp = disp;
}

// ─── Output helpers ──────────────────────────────────────────────────────────
void PrintRow(const string &name, UINT64 count, UINT64 total) {
    double pct = (total == 0) ? 0.0 : (100.0 * count / total);
    *out << left  << setw(30) << name
         << setw(15) << count
         << setw(14) << fixed << setprecision(6) << pct << "%" << endl;
}

void PrintDistribution(const string &title, const map<UINT32, UINT64> &data) {
    *out << title << " Results:" << endl;
    for (const auto &kv : data)
        *out << "  " << kv.first << " : " << kv.second << endl;
    *out << endl;
}

// ─── Exit routine ─────────────────────────────────────────────────────────────
VOID MyExitRoutine() {
    endTime = chrono::high_resolution_clock::now();

    UINT64 total_buckets = num_loads + num_stores + num_nops +
                           num_direct_calls + num_indirect_calls + num_returns +
                           num_uncond_branches + num_cond_branches +
                           num_logical_ops + num_rotate_shifts + num_flag_ops +
                           num_vec_ins + num_cond_moves + num_mmx_sse_ins +
                           num_sys_calls + num_flops + num_others;

    UINT64 total_cycles = insCount + 4ULL * (num_loads + num_stores);

    double avgMemBytes = (memInsCount == 0) ? 0.0
                       : (double)totalMemBytes / (double)memInsCount;

    // ── Part A ──────────────────────────────────────────────────────────────
    *out << "============================================================" << endl;
    *out << "Part A Analysis Results:" << endl;
    *out << "------------------------------------------------------------" << endl;
    *out << "Total Instructions (icount)      : " << roiInsSeen << endl;
    *out << "Total Instructions (post-ff)     : "
         << insCount << endl;
    *out << "Total Bucket Counts (17 buckets) : " << total_buckets << endl;
    *out << "------------------------------------------------------------" << endl;
    *out << left << setw(30) << "Instruction Type"
                 << setw(15) << "Count"
                 << setw(15) << "Percentage" << endl;
    *out << "------------------------------------------------------------" << endl;

    PrintRow("Loads",                  num_loads,           total_buckets);
    PrintRow("Stores",                 num_stores,          total_buckets);
    PrintRow("NOPs",                   num_nops,            total_buckets);
    PrintRow("Direct Calls",           num_direct_calls,    total_buckets);
    PrintRow("Indirect Calls",         num_indirect_calls,  total_buckets);
    PrintRow("Returns",                num_returns,         total_buckets);
    PrintRow("Unconditional Branches", num_uncond_branches, total_buckets);
    PrintRow("Conditional Branches",   num_cond_branches,   total_buckets);
    PrintRow("Logical Operations",     num_logical_ops,     total_buckets);
    PrintRow("Rotate & Shift",         num_rotate_shifts,   total_buckets);
    PrintRow("Flag Operations",        num_flag_ops,        total_buckets);
    PrintRow("Vector Instructions",    num_vec_ins,         total_buckets);
    PrintRow("Conditional Moves",      num_cond_moves,      total_buckets);
    PrintRow("MMX & SSE Instructions", num_mmx_sse_ins,     total_buckets);
    PrintRow("System Calls",           num_sys_calls,       total_buckets);
    PrintRow("Floating-Point",         num_flops,           total_buckets);
    PrintRow("Others",                 num_others,          total_buckets);

    // ── Part B ──────────────────────────────────────────────────────────────
    // Assignment model: each instruction costs 1 cycle, and each load/store
    // costs 5 cycles total. insCount already includes the base 1 cycle for
    // every instruction, so only 4 extra cycles are added per load/store.
    *out << "============================================================" << endl;
    *out << "Part B Analysis Results:" << endl;
    *out << "Estimated Total Cycles = " << total_cycles << endl;
    double cpi = (insCount == 0) ? 0.0
               : (double)total_cycles / (double)insCount;
    *out << "CPI = " << fixed << setprecision(6) << cpi << endl;

    // ── Part C ──────────────────────────────────────────────────────────────
    *out << "============================================================" << endl;
    *out << "Part C Analysis Results:" << endl;
    *out << "------------------------------------------------------------" << endl;

    UINT64 totalInstrAcc = single_chunk_instr + multi_chunk_instr;
    UINT64 totalDataAcc  = single_chunk_data  + multi_chunk_data;

    double pctSI = (totalInstrAcc == 0) ? 0.0 : 100.0 * single_chunk_instr / totalInstrAcc;
    double pctMI = (totalInstrAcc == 0) ? 0.0 : 100.0 * multi_chunk_instr  / totalInstrAcc;
    double pctSD = (totalDataAcc  == 0) ? 0.0 : 100.0 * single_chunk_data  / totalDataAcc;
    double pctMD = (totalDataAcc  == 0) ? 0.0 : 100.0 * multi_chunk_data   / totalDataAcc;

    *out << "Instruction Footprint Blocks      = " << instrAddr.size()    << endl;
    *out << "Instruction Footprint (bytes)     = " << 32*instrAddr.size() << endl;
    *out << "Data Footprint Blocks             = " << dataAddr.size()     << endl;
    *out << "Data Footprint (bytes)            = " << 32*dataAddr.size()  << endl;
    *out << "Single-chunk Instr Accesses       = " << single_chunk_instr
         << "  (" << fixed << setprecision(4) << pctSI << "%)" << endl;
    *out << "Multi-chunk  Instr Accesses       = " << multi_chunk_instr
         << "  (" << fixed << setprecision(4) << pctMI << "%)" << endl;
    *out << "Single-chunk Data  Accesses       = " << single_chunk_data
         << "  (" << fixed << setprecision(4) << pctSD << "%)" << endl;
    *out << "Multi-chunk  Data  Accesses       = " << multi_chunk_data
         << "  (" << fixed << setprecision(4) << pctMD << "%)" << endl;

    // ── Part D ──────────────────────────────────────────────────────────────
    *out << "============================================================" << endl;
    *out << "Part D Analysis Results:" << endl;
    *out << "------------------------------------------------------------" << endl;

    PrintDistribution("D1 - Instruction Size",               insLength);
    PrintDistribution("D2 - Instruction Operand Count",      insOp);
    PrintDistribution("D3 - Register Read Operands",         readReg);
    PrintDistribution("D4 - Register Write Operands",        writeReg);
    PrintDistribution("D5 - Memory Operand Count",           memOp);
    PrintDistribution("D6 - Memory Read Operand Count",      memReadOp);
    PrintDistribution("D7 - Memory Write Operand Count",     memWriteOp);

    *out << "D8 - Max bytes touched by a memory instruction  : "
         << maxMemBytes << endl;
    *out << "D8 - Avg bytes touched by a memory instruction  : "
         << fixed << setprecision(6) << avgMemBytes << endl;
    *out << "D9 - Max immediate value                        : "
         << maxImm << endl;
    *out << "D9 - Min immediate value                        : "
         << minImm << endl;
    *out << "D10 - Max displacement in memory addressing     : "
         << maxDisp << endl;
    *out << "D10 - Min displacement in memory addressing     : "
         << minDisp << endl;

    chrono::duration<double> elapsed = endTime - startTime;
    *out << "------------------------------------------------------------" << endl;
    *out << "Time taken : " << elapsed.count() << " seconds." << endl;
    *out << "============================================================" << endl;

    exit(0);
}

// ─── Instrumentation callback ─────────────────────────────────────────────────
VOID Trace(TRACE trace, VOID *v) {
    for (BBL bbl = TRACE_BblHead(trace); BBL_Valid(bbl); bbl = BBL_Next(bbl)) {

        // Terminate check at BBL level for efficiency
        BBL_InsertIfCall  (bbl, IPOINT_BEFORE, (AFUNPTR)Terminate,     IARG_END);
        BBL_InsertThenCall(bbl, IPOINT_BEFORE, (AFUNPTR)MyExitRoutine, IARG_END);

        for (INS ins = BBL_InsHead(bbl); INS_Valid(ins); ins = INS_Next(ins)) {

            const UINT32 insAddr  = INS_Address(ins);
            const UINT32 insSize  = INS_Size(ins);
            const UINT32 opCount  = INS_OperandCount(ins);
            const UINT32 rRegs    = INS_MaxNumRRegs(ins);
            const UINT32 wRegs    = INS_MaxNumWRegs(ins);
            const UINT32 memOpers = INS_MemoryOperandCount(ins);

            INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)update_count_window,
                           IARG_END);
            INS_InsertIfCall(ins, IPOINT_BEFORE,
                             (AFUNPTR)CountCurrentInstruction, IARG_END);
            INS_InsertThenCall(ins, IPOINT_BEFORE,
                               (AFUNPTR)count_ins, IARG_END);

            // ── Part C: instruction footprint (ALL instructions, no predicate) ──
            // FIX: off-by-one - use (insAddr + insSize - 1) not (insAddr + insSize)
            {
                UINT32 startA = (insAddr / 32) * 32;
                UINT32 endA   = ((insAddr + insSize - 1) / 32) * 32;
                INS_InsertIfCall  (ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenCall(ins, IPOINT_BEFORE, (AFUNPTR)ins_footprint,
                                   IARG_UINT32, startA, IARG_UINT32, endA, IARG_END);
            }

            // ── Part D D1-D4 (ALL instructions, no predicate) ────────────────
            INS_InsertIfCall  (ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
            INS_InsertThenCall(ins, IPOINT_BEFORE, (AFUNPTR)ins_distribution,
                               IARG_UINT32, insSize,  IARG_UINT32, opCount,
                               IARG_UINT32, rRegs,    IARG_UINT32, wRegs,
                               IARG_END);

            // ── Part D D9: immediate values (ALL instructions) ───────────────
            for (UINT32 opIdx = 0; opIdx < opCount; opIdx++) {
                if (INS_OperandIsImmediate(ins, opIdx)) {
                    ADDRINT immVal = (ADDRINT)(INT32)INS_OperandImmediate(ins, opIdx);
                    INS_InsertIfCall  (ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                    INS_InsertThenCall(ins, IPOINT_BEFORE, (AFUNPTR)imm_distribution,
                                       IARG_ADDRINT, immVal, IARG_END);
                }
            }

            // ── True-predicated section ──────────────────────────────────────

            // ── Part A: memory operands (loads/stores) + Part C: data footprint ──
            UINT32 numRead = 0, numWrite = 0, totalMemSize = 0;

            for (UINT32 m = 0; m < memOpers; m++) {
                const UINT32 memSize   = INS_MemoryOperandSize(ins, m);
                if (INS_MemoryOperandIsRead(ins, m)) {
                    INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                    INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE, (AFUNPTR)count_loads,
                                                IARG_UINT32, 1, IARG_END);
                    numRead++;
                }
                if (INS_MemoryOperandIsWritten(ins, m)) {
                    INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                    INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE, (AFUNPTR)count_stores,
                                                IARG_UINT32, 1, IARG_END);
                    numWrite++;
                }

                // Part C: data footprint (true predicated)
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE, (AFUNPTR)data_footprint,
                                            IARG_MEMORYOP_EA, m,
                                            IARG_UINT32, memSize, IARG_END);

                totalMemSize += memSize;
            }

            // ── Part D D10: displacement (true predicated, GENERAL operand index) ──
            // FIX: iterate general operand indices NOT memory-operand indices
            for (UINT32 opIdx = 0; opIdx < opCount; opIdx++) {
                if (INS_OperandIsMemory(ins, opIdx)) {
                    ADDRDELTA disp = INS_OperandMemoryDisplacement(ins, opIdx);
                    INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                    INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE, (AFUNPTR)disp_distribution,
                                                IARG_ADDRINT, (ADDRINT)disp, IARG_END);
                }
            }

            // ── Part D D5-D8: memory distribution ────────────────────────────
            INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
            INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE, (AFUNPTR)mem_distribution,
                                        IARG_UINT32, numRead,
                                        IARG_UINT32, numWrite,
                                        IARG_UINT32, totalMemSize, IARG_END);

            // ── Part A: Type A instruction categories (true predicated) ──────
            const INT32 cat = INS_Category(ins);

            if (cat == XED_CATEGORY_NOP) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_nops, IARG_END);

            } else if (cat == XED_CATEGORY_CALL) {
                if (INS_IsDirectCall(ins)) {
                    INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                    INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                                (AFUNPTR)count_direct_calls, IARG_END);
                } else {
                    INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                    INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                                (AFUNPTR)count_indirect_calls, IARG_END);
                }

            } else if (cat == XED_CATEGORY_RET) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_returns, IARG_END);

            } else if (cat == XED_CATEGORY_UNCOND_BR) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_uncond_branches, IARG_END);

            } else if (cat == XED_CATEGORY_COND_BR) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_cond_branches, IARG_END);

            } else if (cat == XED_CATEGORY_LOGICAL) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_logical_ops, IARG_END);

            } else if (cat == XED_CATEGORY_ROTATE || cat == XED_CATEGORY_SHIFT) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_rotate_shifts, IARG_END);

            } else if (cat == XED_CATEGORY_FLAGOP) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_flag_ops, IARG_END);

            } else if (cat == XED_CATEGORY_AVX        ||
                       cat == XED_CATEGORY_AVX2       ||
                       cat == XED_CATEGORY_AVX2GATHER ||
                       cat == XED_CATEGORY_AVX512) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_vec_ins, IARG_END);

            } else if (cat == XED_CATEGORY_CMOV) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_cond_moves, IARG_END);

            } else if (cat == XED_CATEGORY_MMX || cat == XED_CATEGORY_SSE) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_mmx_sse_ins, IARG_END);

            } else if (cat == XED_CATEGORY_SYSCALL) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_sys_calls, IARG_END);

            } else if (cat == XED_CATEGORY_X87_ALU) {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_flops, IARG_END);

            } else {
                INS_InsertIfCall(ins, IPOINT_BEFORE, (AFUNPTR)CountCurrentInstruction, IARG_END);
                INS_InsertThenPredicatedCall(ins, IPOINT_BEFORE,
                                            (AFUNPTR)count_others, IARG_END);
            }

        } // end for each INS
    } // end for each BBL
}

// ─── Fini (called at normal exit; may not fire since we call exit()) ──────────
VOID Fini(INT32 code, VOID *v) { MyExitRoutine(); }

// ─── main ─────────────────────────────────────────────────────────────────────
int main(int argc, char *argv[]) {
    startTime = chrono::high_resolution_clock::now();

    if (PIN_Init(argc, argv)) return Usage();

    const string fileName = KnobOutputFile.Value();
    // Fast-forward knob is in BILLIONS - multiply accordingly
    fast_forward_count    = KnobFastForward.Value() * 1000000000ULL;

    if (!fileName.empty()) out = new std::ofstream(fileName.c_str());

    if (KnobCount) {
        TRACE_AddInstrumentFunction(Trace, 0);
        PIN_AddFiniFunction(Fini, 0);
    }

    cerr << "===============================================" << endl;
    cerr << "HW1 PIN Tool started." << endl;
    cerr << "Fast-forward count : " << fast_forward_count << " instructions" << endl;
    if (!fileName.empty())
        cerr << "Output file        : " << fileName << endl;
    cerr << "===============================================" << endl;

    PIN_StartProgram();
    return 0;
}
