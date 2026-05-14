#include "pin.H"
#include <fstream>
#include <cstdint>
#include <string>

static const ADDRINT SQUARE_OFFSET   = 0x7785;
static const ADDRINT MULTIPLY_OFFSET = 0x7795;

static ADDRINT g_square_addr   = 0;
static ADDRINT g_multiply_addr = 0;

static UINT64  g_key      = 0;
static INT32   g_sq_count = 0;

KNOB<std::string> KnobOutputFile(KNOB_MODE_WRITEONCE, "pintool", "o", "key.txt", "");

VOID square_analysis() {
    g_sq_count++;
}

VOID multiply_analysis() {
    INT32 bit_pos = 64 - g_sq_count;
    if (bit_pos >= 0 && bit_pos < 64) {
        g_key |= (1ULL << bit_pos);
    }
}

VOID ImageLoad(IMG img, VOID *v) {
    if (IMG_IsMainExecutable(img)) {
        ADDRINT base = IMG_LowAddress(img);
        g_square_addr = base + SQUARE_OFFSET;
        g_multiply_addr = base + MULTIPLY_OFFSET;
    }
}

VOID InstrumentInstruction(INS ins, VOID *v) {
    ADDRINT addr = INS_Address(ins);
    if (addr == g_square_addr) {
        INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)square_analysis, IARG_END);
    } else if (addr == g_multiply_addr) {
        INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)multiply_analysis, IARG_END);
    }
}

VOID Fini(INT32 code, VOID *v) {
    std::ofstream outfile(KnobOutputFile.Value().c_str());
    if (outfile.is_open()) {
        outfile << g_key << "\n";
        outfile.close();
    }
}

int main(int argc, char *argv[]) {
    PIN_InitSymbols();
    if (PIN_Init(argc, argv)) return -1;

    IMG_AddInstrumentFunction(ImageLoad, 0);
    INS_AddInstrumentFunction(InstrumentInstruction, 0);
    PIN_AddFiniFunction(Fini, 0);

    PIN_StartProgram();
    return 0;
}
