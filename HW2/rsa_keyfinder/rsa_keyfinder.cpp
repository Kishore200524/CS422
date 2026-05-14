/*
 * rsa_keyfinder.cpp
 * ─────────────────────────────────────────────────────────────────────────────
 * PIN Tool for CS422 Assignment 2
 *
 * Target: leaky_rsa  (64-bit static-PIE, stripped)
 *
 * Vulnerability exploited
 * ───────────────────────
 * The binary performs RSA decryption via the "Square-and-Multiply" algorithm:
 *
 *   result = 1
 *   for i = 63 downto 0:
 *       result = (result * result) mod n        ← SQUARE  (always)
 *       if key_bit[i] == 1:
 *           result = (result * base) mod n      ← MULTIPLY (only if bit=1)
 *
 * The two critical instructions in the main decryption loop are:
 *
 *   0x7785  imul %rsi, %rax    ← SQUARE  instruction
 *   0x7795  imul $0x357,%rdx,%rax  ← MULTIPLY instruction
 *            (only reached when current key bit == 1)
 *
 * These are file-relative virtual addresses valid for the given binary.
 * Because the binary is a PIE, we add IMG_LowAddress(img) at runtime.
 *
 * Key reconstruction
 * ──────────────────
 * The loop counter starts at 63 and decrements to 0.
 * ∴ the k-th SQUARE (k = 1..64) corresponds to bit position (64 − k).
 * If a MULTIPLY fires between SQUARE k and SQUARE k+1, bit (64−k) = 1.
 *
 * Output
 * ──────
 * Writes the extracted 64-bit key in decimal to "key.txt".
 * ─────────────────────────────────────────────────────────────────────────────
 */

#include "pin.H"
#include <iostream>
#include <fstream>
#include <cstdint>
#include <string>

/* ── Offsets of the two key instructions from the PIE load base ─────────── */
static const ADDRINT SQUARE_OFFSET   = 0x7785;   /* imul %rsi, %rax         */
static const ADDRINT MULTIPLY_OFFSET = 0x7795;   /* imul $0x357,%rdx,%rax   */

/* ── Runtime absolute addresses (filled in ImageLoad callback) ───────────── */
static ADDRINT g_square_addr   = 0;
static ADDRINT g_multiply_addr = 0;

/* ── Key-extraction state ───────────────────────────────────────────────── */
static UINT64  g_key      = 0;   /* the reconstructed key                    */
static INT32   g_sq_count = 0;   /* how many SQUAREs have fired so far       */

/* ── Command-line knob for output file ─────────────────────────────────── */
KNOB<std::string> KnobOutputFile(KNOB_MODE_WRITEONCE, "pintool",
    "o", "key.txt", "Output file for extracted RSA key");

/* ══════════════════════════════════════════════════════════════════════════
 *  Analysis routines  (called at runtime for every target instruction)
 * ══════════════════════════════════════════════════════════════════════════ */

/*
 * square_analysis
 * ───────────────
 * Invoked each time the SQUARE instruction executes.
 * Increments the square counter; the current bit position is (64 − sq_count).
 */
VOID square_analysis()
{
    g_sq_count++;
    /* bit position being processed = 64 − g_sq_count                       */
}

/*
 * multiply_analysis
 * ─────────────────
 * Invoked each time the MULTIPLY instruction executes.
 * A multiply always follows a square within the same loop iteration,
 * so the bit position is still (64 − g_sq_count).
 */
VOID multiply_analysis()
{
    INT32 bit_pos = 64 - g_sq_count;   /* ranges 63 → 0 as sq_count goes 1 → 64 */
    if (bit_pos >= 0 && bit_pos < 64) {
        g_key |= (1ULL << bit_pos);
    }
}

/* ══════════════════════════════════════════════════════════════════════════
 *  Instrumentation callbacks
 * ══════════════════════════════════════════════════════════════════════════ */

/*
 * ImageLoad
 * ─────────
 * Called when an image is loaded.  We locate the main executable and compute
 * the runtime addresses of our two target instructions.
 */
VOID ImageLoad(IMG img, VOID *v)
{
    if (IMG_IsMainExecutable(img)) {
        ADDRINT base    = IMG_LowAddress(img);
        g_square_addr   = base + SQUARE_OFFSET;
        g_multiply_addr = base + MULTIPLY_OFFSET;

        std::cerr << "[rsa_keyfinder] Image base  : 0x" << std::hex << base          << std::dec << "\n";
        std::cerr << "[rsa_keyfinder] SQUARE  addr: 0x" << std::hex << g_square_addr << std::dec << "\n";
        std::cerr << "[rsa_keyfinder] MULTIPLY addr: 0x"<< std::hex << g_multiply_addr<< std::dec << "\n";
    }
}

/*
 * InstrumentInstruction
 * ─────────────────────
 * Called by PIN for every instruction before it is JIT-compiled.
 * We insert our analysis callbacks only at the two target addresses.
 */
VOID InstrumentInstruction(INS ins, VOID *v)
{
    ADDRINT addr = INS_Address(ins);

    if (addr == g_square_addr) {
        INS_InsertCall(ins, IPOINT_BEFORE,
                       (AFUNPTR)square_analysis,
                       IARG_END);
    }
    else if (addr == g_multiply_addr) {
        INS_InsertCall(ins, IPOINT_BEFORE,
                       (AFUNPTR)multiply_analysis,
                       IARG_END);
    }
}

/*
 * Fini
 * ────
 * Called once at program exit.  Write the extracted key to the output file.
 */
VOID Fini(INT32 code, VOID *v)
{
    std::string outpath = KnobOutputFile.Value();
    std::ofstream outfile(outpath.c_str());
    if (!outfile.is_open()) {
        std::cerr << "[rsa_keyfinder] ERROR: cannot open output file: " << outpath << "\n";
        return;
    }

    outfile << g_key << "\n";
    outfile.close();

    /* ── Summary to stderr ─────────────────────────────────────── */
    std::cerr << "\n[rsa_keyfinder] ─────────────────────────────────────\n";
    std::cerr << "[rsa_keyfinder] Total SQUARE   operations  : " << g_sq_count << "\n";
    std::cerr << "[rsa_keyfinder] Total MULTIPLY operations  : " << __builtin_popcountll(g_key) << "\n";
    std::cerr << "[rsa_keyfinder] Extracted key (decimal)    : " << g_key << "\n";
    std::cerr << "[rsa_keyfinder] Extracted key (hex)        : 0x" << std::hex << g_key << std::dec << "\n";
    std::cerr << "[rsa_keyfinder] Key written to             : " << outpath << "\n";
    std::cerr << "[rsa_keyfinder] ─────────────────────────────────────\n";
}

/* ══════════════════════════════════════════════════════════════════════════
 *  main
 * ══════════════════════════════════════════════════════════════════════════ */

INT32 Usage()
{
    std::cerr << "Usage: pin -t rsa_keyfinder.so -- ./leaky_rsa\n";
    // PIN 4.x compatible help string:
    std::cerr << KNOB_BASE::StringKnobSummary() << "\n";
    return -1;
}

int main(int argc, char *argv[])
{
    /* Initialise symbol table (needed for some PIN internals) */
    PIN_InitSymbols();

    if (PIN_Init(argc, argv)) {
        return Usage();
    }

    /* Register callbacks */
    IMG_AddInstrumentFunction(ImageLoad, 0);
    INS_AddInstrumentFunction(InstrumentInstruction, 0);
    PIN_AddFiniFunction(Fini, 0);

    /* Never returns */
    PIN_StartProgram();
    return 0;
}
