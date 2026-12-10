//dgb_buffer.h - DGB_BUFFER API (replaces std::vector<uint8_t>)
#ifndef DGB_BUFFER_H
#define DGB_BUFFER_H

#include "dgb_types.h"

//

//initialize a buffer with given initial capacity
BOOL DgbBufInit(DGB_BUFFER* buf, uint32_t capacity);

//initialize from existing data (copies data)
BOOL DgbBufInitFrom(DGB_BUFFER* buf, const uint8_t* data, uint32_t len);

//free buffer memory
void DgbBufFree(DGB_BUFFER* buf);

//clear buffer (sets length to 0 but keeps capacity)
void DgbBufClear(DGB_BUFFER* buf);

//ensure buffer has at least 'needed' bytes of capacity
BOOL DgbBufReserve(DGB_BUFFER* buf, uint32_t needed);

//resize buffer to exact length (grows capacity if needed)
BOOL DgbBufResize(DGB_BUFFER* buf, uint32_t newLen);

//append a single byte
BOOL DgbBufAppendByte(DGB_BUFFER* buf, uint8_t b);

//append multiple bytes
BOOL DgbBufAppend(DGB_BUFFER* buf, const uint8_t* data, uint32_t len);

//append another buffer
BOOL DgbBufAppendBuf(DGB_BUFFER* buf, const DGB_BUFFER* src);

//insert bytes at position (shifts existing data)
BOOL DgbBufInsert(DGB_BUFFER* buf, uint32_t pos, const uint8_t* data, uint32_t len);

//prepend bytes at beginning
BOOL DgbBufPrepend(DGB_BUFFER* buf, const uint8_t* data, uint32_t len);

//copy from another buffer
BOOL DgbBufCopy(DGB_BUFFER* dst, const DGB_BUFFER* src);

//assign data (replaces content)
BOOL DgbBufAssign(DGB_BUFFER* buf, const uint8_t* data, uint32_t len);

//get pointer to data at offset
uint8_t* DgbBufAt(DGB_BUFFER* buf, uint32_t offset);

//get const pointer to data
const uint8_t* DgbBufData(const DGB_BUFFER* buf);

//get current length
uint32_t DgbBufLen(const DGB_BUFFER* buf);

//check if empty
BOOL DgbBufEmpty(const DGB_BUFFER* buf);


//append uint16 in little-endian
BOOL DgbBufAppendU16LE(DGB_BUFFER* buf, uint16_t v);

//append uint32 in little-endian
BOOL DgbBufAppendU32LE(DGB_BUFFER* buf, uint32_t v);

//append uint16 in big-endian
BOOL DgbBufAppendU16BE(DGB_BUFFER* buf, uint16_t v);

//append uint32 in big-endian
BOOL DgbBufAppendU32BE(DGB_BUFFER* buf, uint32_t v);

//append zeros
BOOL DgbBufAppendZeros(DGB_BUFFER* buf, uint32_t count);


//append DER length encoding
BOOL DgbBufAppendDerLen(DGB_BUFFER* buf, uint32_t len);

//calculate bytes needed for DER length
uint32_t DgbDerLenSize(uint32_t len);

//append complete TLV (tag + DER length + value)
BOOL DgbBufAppendTLV(DGB_BUFFER* buf, uint8_t tag, const uint8_t* value, uint32_t valueLen);


//output accumulator - coalesces many small lines into a few large
//BeaconPrintf chunks (each BeaconPrintf arrives as a separate "received
//output" chunk in CS; heap-based, flushed at a size threshold)

typedef struct _DG_OUT_ACC {
    char* buf;
    uint32_t len;
    uint32_t cap;
} DGB_OUT_ACC;

//allocate the accumulator (heap, initial 4KB). returns FALSE on alloc failure
BOOL DgbOutAccInit(DGB_OUT_ACC* acc);

//free the accumulator
void DgbOutAccFree(DGB_OUT_ACC* acc);

//flush accumulated content via BeaconPrintf(CALLBACK_OUTPUT) and reset
void DgbOutAccFlush(DGB_OUT_ACC* acc);

//vsnprintf-append a formatted line (auto-flushes at the size threshold)
void DgbOutAccPrintf(DGB_OUT_ACC* acc, const char* fmt, ...);

#endif //dG_BUFFER_H
