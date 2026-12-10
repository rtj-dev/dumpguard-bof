//dgb_buffer.c - dgb_buffer implementation
#include "dgb_buffer.h"

#ifdef BOF
#include "beacon.h"

//gcc -O2 emits bare memset libcalls for aggregate zero-initialisation even
//under -fno-builtin -fno-tree-loop-distribute-patterns; satisfy them locally
//so the object has no unresolvable undefined symbols. beacon.h's
//#define memset MSVCRT$memset must not rewrite this definition
#pragma push_macro("memset")
#undef memset
void* memset(void* p, int v, __SIZE_TYPE__ n) {
    uint8_t* b = (uint8_t*)p;
    for (__SIZE_TYPE__ i = 0; i < n; i++) b[i] = (uint8_t)v;
    return p;
}
#pragma pop_macro("memset")
#else
#include <stdlib.h>
#include <string.h>
#endif

//internal helpers
static void* dgb_alloc(size_t size) {
#ifdef BOF
    return (void*)LocalAlloc(LPTR, size);
#else
    return calloc(1, size);
#endif
}

static void* dgb_realloc(void* ptr, size_t size) {
#ifdef BOF
    if (!ptr) return (void*)LocalAlloc(LPTR, size);
    return (void*)LocalReAlloc((HLOCAL)ptr, size, LMEM_MOVEABLE | LMEM_ZEROINIT);
#else
    return realloc(ptr, size);
#endif
}

static void dgb_free(void* ptr) {
    if (!ptr) return;
#ifdef BOF
    LocalFree((HLOCAL)ptr);
#else
    free(ptr);
#endif
}

static void dgb_memcpy(void* dst, const void* src, size_t len) {
#ifdef BOF
    RtlMoveMemory(dst, src, len);
#else
    memcpy(dst, src, len);
#endif
}

static void dgb_memset(void* dst, int c, size_t len) {
#ifdef BOF
    if (c == 0) {
        RtlZeroMemory(dst, len);
    } else {
        uint8_t* p = (uint8_t*)dst;
        for (size_t i = 0; i < len; i++) p[i] = (uint8_t)c;
    }
#else
    memset(dst, c, len);
#endif
}

static void dgb_memmove(void* dst, const void* src, size_t len) {
#ifdef BOF
    RtlMoveMemory(dst, src, len);
#else
    memmove(dst, src, len);
#endif
}


//buffer managment implementation


BOOL DgbBufInit(DGB_BUFFER* buf, uint32_t capacity) {
    if (!buf) return FALSE;
    buf->data = NULL;
    buf->length = 0;
    buf->capacity = 0;
    if (capacity > 0) {
        buf->data = (uint8_t*)dgb_alloc(capacity);
        if (!buf->data) return FALSE;
        buf->capacity = capacity;
    }
    return TRUE;
}

BOOL DgbBufInitFrom(DGB_BUFFER* buf, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    buf->data = NULL;
    buf->length = 0;
    buf->capacity = 0;
    if (len > 0 && data) {
        buf->data = (uint8_t*)dgb_alloc(len);
        if (!buf->data) return FALSE;
        dgb_memcpy(buf->data, data, len);
        buf->length = len;
        buf->capacity = len;
    }
    return TRUE;
}

void DgbBufFree(DGB_BUFFER* buf) {
    if (!buf) return;
    if (buf->data) {
        dgb_free(buf->data);
    }
    buf->data = NULL;
    buf->length = 0;
    buf->capacity = 0;
}

void DgbBufClear(DGB_BUFFER* buf) {
    if (!buf) return;
    buf->length = 0;
}

BOOL DgbBufReserve(DGB_BUFFER* buf, uint32_t needed) {
    if (!buf) return FALSE;
    if (needed <= buf->capacity) return TRUE;

    //grow by 1.5x or to needed
    uint32_t newCap = buf->capacity + (buf->capacity >> 1);
    if (newCap < needed) newCap = needed;
    if (newCap < 64) newCap = 64;

    uint8_t* newData = (uint8_t*)dgb_realloc(buf->data, newCap);
    if (!newData) return FALSE;

    buf->data = newData;
    buf->capacity = newCap;
    return TRUE;
}

BOOL DgbBufResize(DGB_BUFFER* buf, uint32_t newLen) {
    if (!buf) return FALSE;
    if (!DgbBufReserve(buf, newLen)) return FALSE;
    if (newLen > buf->length) {
        //zero new bytes
        dgb_memset(buf->data + buf->length, 0, newLen - buf->length);
    }
    buf->length = newLen;
    return TRUE;
}

BOOL DgbBufAppendByte(DGB_BUFFER* buf, uint8_t b) {
    if (!buf) return FALSE;
    if (!DgbBufReserve(buf, buf->length + 1)) return FALSE;
    buf->data[buf->length++] = b;
    return TRUE;
}

BOOL DgbBufAppend(DGB_BUFFER* buf, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    if (len == 0) return TRUE;
    if (!data) return FALSE;
    if (!DgbBufReserve(buf, buf->length + len)) return FALSE;
    dgb_memcpy(buf->data + buf->length, data, len);
    buf->length += len;
    return TRUE;
}

BOOL DgbBufAppendBuf(DGB_BUFFER* buf, const DGB_BUFFER* src) {
    if (!buf || !src) return FALSE;
    return DgbBufAppend(buf, src->data, src->length);
}

BOOL DgbBufInsert(DGB_BUFFER* buf, uint32_t pos, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    if (len == 0) return TRUE;
    if (!data) return FALSE;
    if (pos > buf->length) pos = buf->length;

    if (!DgbBufReserve(buf, buf->length + len)) return FALSE;

    //shift existing data
    if (pos < buf->length) {
        dgb_memmove(buf->data + pos + len, buf->data + pos, buf->length - pos);
    }

    dgb_memcpy(buf->data + pos, data, len);
    buf->length += len;
    return TRUE;
}

BOOL DgbBufPrepend(DGB_BUFFER* buf, const uint8_t* data, uint32_t len) {
    return DgbBufInsert(buf, 0, data, len);
}

BOOL DgbBufCopy(DGB_BUFFER* dst, const DGB_BUFFER* src) {
    if (!dst) return FALSE;
    DgbBufClear(dst);
    if (!src || src->length == 0) return TRUE;
    return DgbBufAppend(dst, src->data, src->length);
}

BOOL DgbBufAssign(DGB_BUFFER* buf, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    DgbBufClear(buf);
    return DgbBufAppend(buf, data, len);
}

uint8_t* DgbBufAt(DGB_BUFFER* buf, uint32_t offset) {
    if (!buf || offset >= buf->length) return NULL;
    return buf->data + offset;
}

const uint8_t* DgbBufData(const DGB_BUFFER* buf) {
    return buf ? buf->data : NULL;
}

uint32_t DgbBufLen(const DGB_BUFFER* buf) {
    return buf ? buf->length : 0;
}

BOOL DgbBufEmpty(const DGB_BUFFER* buf) {
    return !buf || buf->length == 0;
}


//endian helpers


BOOL DgbBufAppendU16LE(DGB_BUFFER* buf, uint16_t v) {
    uint8_t b[2] = { (uint8_t)(v & 0xFF), (uint8_t)((v >> 8) & 0xFF) };
    return DgbBufAppend(buf, b, 2);
}

BOOL DgbBufAppendU32LE(DGB_BUFFER* buf, uint32_t v) {
    uint8_t b[4] = {
        (uint8_t)(v & 0xFF),
        (uint8_t)((v >> 8) & 0xFF),
        (uint8_t)((v >> 16) & 0xFF),
        (uint8_t)((v >> 24) & 0xFF)
    };
    return DgbBufAppend(buf, b, 4);
}

BOOL DgbBufAppendU16BE(DGB_BUFFER* buf, uint16_t v) {
    uint8_t b[2] = { (uint8_t)((v >> 8) & 0xFF), (uint8_t)(v & 0xFF) };
    return DgbBufAppend(buf, b, 2);
}

BOOL DgbBufAppendU32BE(DGB_BUFFER* buf, uint32_t v) {
    uint8_t b[4] = {
        (uint8_t)((v >> 24) & 0xFF),
        (uint8_t)((v >> 16) & 0xFF),
        (uint8_t)((v >> 8) & 0xFF),
        (uint8_t)(v & 0xFF)
    };
    return DgbBufAppend(buf, b, 4);
}

BOOL DgbBufAppendZeros(DGB_BUFFER* buf, uint32_t count) {
    if (!buf || count == 0) return TRUE;
    if (!DgbBufReserve(buf, buf->length + count)) return FALSE;
    dgb_memset(buf->data + buf->length, 0, count);
    buf->length += count;
    return TRUE;
}


//der length encoding


uint32_t DgbDerLenSize(uint32_t len) {
    if (len < 0x80) return 1;
    if (len < 0x100) return 2;
    if (len < 0x10000) return 3;
    if (len < 0x1000000) return 4;
    return 5;
}

BOOL DgbBufAppendDerLen(DGB_BUFFER* buf, uint32_t len) {
    if (!buf) return FALSE;

    if (len < 0x80) {
        return DgbBufAppendByte(buf, (uint8_t)len);
    }
    else if (len < 0x100) {
        if (!DgbBufAppendByte(buf, 0x81)) return FALSE;
        return DgbBufAppendByte(buf, (uint8_t)len);
    }
    else if (len < 0x10000) {
        if (!DgbBufAppendByte(buf, 0x82)) return FALSE;
        if (!DgbBufAppendByte(buf, (uint8_t)((len >> 8) & 0xFF))) return FALSE;
        return DgbBufAppendByte(buf, (uint8_t)(len & 0xFF));
    }
    else if (len < 0x1000000) {
        if (!DgbBufAppendByte(buf, 0x83)) return FALSE;
        if (!DgbBufAppendByte(buf, (uint8_t)((len >> 16) & 0xFF))) return FALSE;
        if (!DgbBufAppendByte(buf, (uint8_t)((len >> 8) & 0xFF))) return FALSE;
        return DgbBufAppendByte(buf, (uint8_t)(len & 0xFF));
    }
    else {
        if (!DgbBufAppendByte(buf, 0x84)) return FALSE;
        if (!DgbBufAppendByte(buf, (uint8_t)((len >> 24) & 0xFF))) return FALSE;
        if (!DgbBufAppendByte(buf, (uint8_t)((len >> 16) & 0xFF))) return FALSE;
        if (!DgbBufAppendByte(buf, (uint8_t)((len >> 8) & 0xFF))) return FALSE;
        return DgbBufAppendByte(buf, (uint8_t)(len & 0xFF));
    }
}

BOOL DgbBufAppendTLV(DGB_BUFFER* buf, uint8_t tag, const uint8_t* value, uint32_t valueLen) {
    if (!buf) return FALSE;
    if (!DgbBufAppendByte(buf, tag)) return FALSE;
    if (!DgbBufAppendDerLen(buf, valueLen)) return FALSE;
    if (valueLen > 0 && value) {
        if (!DgbBufAppend(buf, value, valueLen)) return FALSE;
    }
    return TRUE;
}


//output accumulator implementation

#include <stdarg.h>

#define DGB_OUT_FLUSH_AT  (24 * 1024)

BOOL DgbOutAccInit(DGB_OUT_ACC* acc)
{
    acc->len = 0;
    acc->cap = 4096;
    acc->buf = (char*)dgb_alloc(acc->cap);
    if (acc->buf) acc->buf[0] = 0;
    return acc->buf != NULL;
}

void DgbOutAccFree(DGB_OUT_ACC* acc)
{
    if (acc->buf) dgb_free(acc->buf);
    acc->buf = NULL;
    acc->len = 0;
    acc->cap = 0;
}

static BOOL dgb_outacc_grow(DGB_OUT_ACC* acc)
{
    uint32_t newCap = acc->cap * 2;
    char* nb = (char*)dgb_realloc(acc->buf, newCap);
    if (!nb) return FALSE;
    acc->buf = nb;
    acc->cap = newCap;
    return TRUE;
}

void DgbOutAccFlush(DGB_OUT_ACC* acc)
{
#ifdef BOF
    if (!acc->buf || acc->len == 0) return;
    acc->buf[acc->len] = 0;
    BeaconPrintf(CALLBACK_OUTPUT, "%s", acc->buf);
    acc->len = 0;
#else
    (void)acc;
#endif
}

void DgbOutAccPrintf(DGB_OUT_ACC* acc, const char* fmt, ...)
{
    if (!acc || !acc->buf) return;

    //msvcrt _vsnprintf returns -1 on truncation - grow and retry once
    for (int attempt = 0; attempt < 2; attempt++) {
        va_list args;
        va_start(args, fmt);
#ifdef BOF
        int w = MSVCRT$_vsnprintf(acc->buf + acc->len, acc->cap - acc->len, fmt, args);
#else
        int w = -1;
#endif
        va_end(args);

        if (w >= 0 && (uint32_t)w < acc->cap - acc->len) {
            acc->len += (uint32_t)w;
            break;
        }
        if (attempt == 0 && dgb_outacc_grow(acc)) continue;
        break;  //grow failed - drop the line rather than crash
    }

#ifdef BOF
    if (acc->len >= DGB_OUT_FLUSH_AT) DgbOutAccFlush(acc);
#endif
}
