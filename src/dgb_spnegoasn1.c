//dgb_spnegoasn1.c - spnego token encoding/decoding

#include "beacon.h"
#include "dgb_spnegoasn1.h"
#include "dgb_asn1_core.h"


//encoding helpers


//encode octet string
static BOOL spn_encode_octet_string(const ASN1octetstring_t* s, DGB_BUFFER* out)
{
    DgbBufClear(out);
    DgbBufAppendByte(out, 0x04);  //octet string tag

    if (!s->value || s->length == 0) {
        DgbBufAppendDerLen(out, 0);
        return TRUE;
    }

    DgbBufAppendDerLen(out, s->length);
    DgbBufAppend(out, s->value, s->length);
    return TRUE;
}

//encode enumerated
static BOOL encode_enum(int value, DGB_BUFFER* out)
{
    DgbBufClear(out);
    DgbBufAppendByte(out, 0x0A);  //enumerated tag
    DgbBufAppendByte(out, 0x01);  // length
    DgbBufAppendByte(out, (uint8_t)(value & 0xFF));
    return TRUE;
}

//encode bit string
static BOOL encode_bitstring(const ASN1bitstring_t* bs, DGB_BUFFER* out)
{
    DgbBufClear(out);

    uint32_t bitLen = bs->length;
    if (!bs->value || bitLen == 0) {
        //empty bit string: 03 01 00
        DgbBufAppendByte(out, 0x03);
        DgbBufAppendByte(out, 0x01);
        DgbBufAppendByte(out, 0x00);
        return TRUE;
    }

    uint32_t bytes = (bitLen + 7) / 8;
    uint32_t unused = bytes * 8 - bitLen;

    DgbBufAppendByte(out, 0x03);           //bit string tag
    DgbBufAppendDerLen(out, bytes + 1);    // +1 for "unused bits" byte
    DgbBufAppendByte(out, (uint8_t)unused);
    DgbBufAppend(out, bs->value, bytes);
    return TRUE;
}


//negtokeninit encoding


BOOL DgbSpnegoEncodeNegTokenInit(const NegTokenInit* nt, DGB_BUFFER* out)
{
    if (!nt || !out) return FALSE;

    DGB_BUFFER content = {0};
    DGB_BUFFER temp = {0};

    DgbBufInit(&content, 4096);
    DgbBufInit(&temp, 256);

    // [0] mechTypes - skipped

    // [1] reqFlags (BIT STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit_reqFlags_present) {
        encode_bitstring(&nt->reqFlags, &temp);
        DgbBufAppendTLV(&content, 0xA1, temp.data, temp.length);
    }

    // [2] mechToken (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit_mechToken_present) {
        spn_encode_octet_string(&nt->mechToken, &temp);
        DgbBufAppendTLV(&content, 0xA2, temp.data, temp.length);
    }

    // [3] mechListMIC (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit_mechListMIC_present) {
        spn_encode_octet_string(&nt->mechListMIC, &temp);
        DgbBufAppendTLV(&content, 0xA3, temp.data, temp.length);
    }

    //build sequence
    DgbBufClear(out);
    DgbBufAppendByte(out, 0x30);
    DgbBufAppendDerLen(out, content.length);
    DgbBufAppend(out, content.data, content.length);

    DgbBufFree(&content);
    DgbBufFree(&temp);

    return TRUE;
}


//negtokeninit2 encoding


BOOL DgbSpnegoEncodeNegTokenInit2(const NegTokenInit2* nt, DGB_BUFFER* out)
{
    if (!nt || !out) return FALSE;

    DGB_BUFFER content = {0};
    DGB_BUFFER temp = {0};

    DgbBufInit(&content, 4096);
    DgbBufInit(&temp, 256);

    // [0] mechTypes - skipped

    // [1] reqFlags (BIT STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit2_reqFlags_present) {
        encode_bitstring(&nt->reqFlags, &temp);
        DgbBufAppendTLV(&content, 0xA1, temp.data, temp.length);
    }

    // [2] mechToken (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit2_mechToken_present) {
        spn_encode_octet_string(&nt->mechToken, &temp);
        DgbBufAppendTLV(&content, 0xA2, temp.data, temp.length);
    }

    // [3] mechListMIC (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit2_mechListMIC_present) {
        spn_encode_octet_string(&nt->mechListMIC, &temp);
        DgbBufAppendTLV(&content, 0xA3, temp.data, temp.length);
    }

    // [4] negHints - ignored

    //build sequence
    DgbBufClear(out);
    DgbBufAppendByte(out, 0x30);
    DgbBufAppendDerLen(out, content.length);
    DgbBufAppend(out, content.data, content.length);

    DgbBufFree(&content);
    DgbBufFree(&temp);

    return TRUE;
}


//negtokentarg encoding


BOOL DgbSpnegoEncodeNegTokenTarg(const NegTokenTarg* nt, DGB_BUFFER* out)
{
    if (!nt || !out) return FALSE;

    DGB_BUFFER content = {0};
    DGB_BUFFER temp = {0};

    DgbBufInit(&content, 4096);
    DgbBufInit(&temp, 256);

    // [0] negResult (ENUMERATED) OPTIONAL
    if (nt->bit_mask & negResult_present) {
        encode_enum((int)nt->negResult, &temp);
        DgbBufAppendTLV(&content, 0xA0, temp.data, temp.length);
    }

    // [1] supportedMech - skipped

    // [2] responseToken (OCTET STRING) OPTIONAL
    if (nt->bit_mask & responseToken_present) {
        spn_encode_octet_string(&nt->responseToken, &temp);
        DgbBufAppendTLV(&content, 0xA2, temp.data, temp.length);
    }

    // [3] mechListMIC (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenTarg_mechListMIC_present) {
        spn_encode_octet_string(&nt->mechListMIC, &temp);
        DgbBufAppendTLV(&content, 0xA3, temp.data, temp.length);
    }

    //build sequence
    DgbBufClear(out);
    DgbBufAppendByte(out, 0x30);
    DgbBufAppendDerLen(out, content.length);
    DgbBufAppend(out, content.data, content.length);

    DgbBufFree(&content);
    DgbBufFree(&temp);

    return TRUE;
}


//negotiationtoken encoding (with choice wrapper)


BOOL DgbSpnegoEncodeNegotiationToken(const NegotiationToken* tok, DGB_BUFFER* out)
{
    if (!tok || !out) return FALSE;

    DGB_BUFFER innerSeq = {0};
    DgbBufInit(&innerSeq, 4096);

    BOOL ok = FALSE;
    uint8_t outerTag = 0xA0;

    switch (tok->choice) {
    case negTokenInit_chosen:
        ok = DgbSpnegoEncodeNegTokenInit(&tok->u.negTokenInit, &innerSeq);
        outerTag = 0xA0;
        break;

    case negTokenTarg_chosen:
        ok = DgbSpnegoEncodeNegTokenTarg(&tok->u.negTokenTarg, &innerSeq);
        outerTag = 0xA1;
        break;

    case negTokenInit2_chosen:
        ok = DgbSpnegoEncodeNegTokenInit2(&tok->u.negTokenInit2, &innerSeq);
        outerTag = 0xA2;
        break;

    default:
        DgbBufFree(&innerSeq);
        return FALSE;
    }

    if (!ok) {
        DgbBufFree(&innerSeq);
        return FALSE;
    }

    //build choice wrapper
    DgbBufClear(out);
    DgbBufAppendByte(out, outerTag);
    DgbBufAppendDerLen(out, innerSeq.length);
    DgbBufAppend(out, innerSeq.data, innerSeq.length);

    DgbBufFree(&innerSeq);
    return TRUE;
}


//spnego token decoding


BOOL DgbSpnegoDecodeInitialNegToken(const uint8_t* data, uint32_t len, InitialNegToken** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    if (!data || len == 0) return FALSE;

    InitialNegToken* t = (InitialNegToken*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(InitialNegToken));
    if (!t) return FALSE;

    //minimal treat as negtokeninit
    t->negToken.choice = negTokenInit_chosen;

    *ppOut = t;
    return TRUE;
}

//helper to read der length
static BOOL spn_der_read_len(const uint8_t* p, uint32_t rem, uint32_t* len, uint32_t* hdr)
{
    if (rem == 0) return FALSE;
    uint8_t b0 = p[0];

    if ((b0 & 0x80) == 0) {
        //short form (hdr=1; rem >= 1 here)
        *len = b0;
        *hdr = 1;
        return (*len <= rem - 1);
    }

    uint32_t n = b0 & 0x7F;
    if (n == 0 || n > 4 || 1 + n > rem) return FALSE;

    *len = 0;
    *hdr = 1 + n;
    uint32_t i;
    for (i = 0; i < n; ++i) {
        *len = (*len << 8) | p[1 + i];
    }
    //bounds-validate here (callers trust a TRUE result): subtraction form so
    //a huge claimed length can never wrap the comparison
    return (*len <= rem - *hdr);
}

//parse negtokentarg inner sequence
static BOOL spn_parse_negtokentarg(const uint8_t* data, uint32_t len, NegTokenTarg* targ)
{
    // data points to start of SEQUENCE (0x30)
    if (len < 2 || data[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!spn_der_read_len(data + 1, len - 1, &seqLen, &seqHdr)) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;
    if (end > len) return FALSE;

    while (off < end) {
        uint8_t tag = data[off++];
        uint32_t fldLen = 0, fldHdr = 0;
        if (!spn_der_read_len(data + off, end - off, &fldLen, &fldHdr)) break;

        uint32_t innerOff = off + fldHdr;
        if (innerOff + fldLen > end) break;

        switch (tag) {
        case 0xA0:  // [0] negResult ENUMERATED
            targ->bit_mask |= negResult_present;
            if (fldLen >= 3 && data[innerOff] == 0x0A) {
                targ->negResult = (NegResult)data[innerOff + 2];
            }
            break;

        case 0xA1:  // [1] supportedMech OID
            targ->bit_mask |= supportedMech_present;
            //oid value not needed - presence (bit_mask) is enough
            break;

        case 0xA2:  // [2] responseToken OCTET STRING
            targ->bit_mask |= responseToken_present;
            //inside [2] is octet string
            if (fldLen >= 2 && data[innerOff] == 0x04) {
                uint32_t osLen = 0, osHdr = 0;
                if (spn_der_read_len(data + innerOff + 1, fldLen - 1, &osLen, &osHdr)) {
                    targ->responseToken.length = osLen;
                    targ->responseToken.value = (uint8_t*)(data + innerOff + 1 + osHdr);
                }
            }
            break;

        case 0xA3:  // [3] mechListMIC OCTET STRING
            targ->bit_mask |= NegTokenTarg_mechListMIC_present;
            if (fldLen >= 2 && data[innerOff] == 0x04) {
                uint32_t osLen = 0, osHdr = 0;
                if (spn_der_read_len(data + innerOff + 1, fldLen - 1, &osLen, &osHdr)) {
                    targ->mechListMIC.length = osLen;
                    targ->mechListMIC.value = (uint8_t*)(data + innerOff + 1 + osHdr);
                }
            }
            break;
        }

        off = innerOff + fldLen;
    }

    return TRUE;
}

//parse negtokeninit inner sequence
//negtokeninit2 shares the field layout but its bit-mask constants are shifted
//one bit down by the extra negHints field - the walk is shared, the masks are
//parameters

static BOOL spn_parse_negtokeninit_impl(const uint8_t* data, uint32_t len, NegTokenInit* init,
    uint32_t reqFlagsBit, uint32_t mechTokenBit, uint32_t mechListMICBit, uint32_t negHintsBit)
{
    // data points to start of SEQUENCE (0x30)
    if (len < 2 || data[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!spn_der_read_len(data + 1, len - 1, &seqLen, &seqHdr)) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;
    if (end > len) return FALSE;

    while (off < end) {
        uint8_t tag = data[off++];
        uint32_t fldLen = 0, fldHdr = 0;
        if (!spn_der_read_len(data + off, end - off, &fldLen, &fldHdr)) break;

        uint32_t innerOff = off + fldHdr;
        if (innerOff + fldLen > end) break;

        switch (tag) {
        case 0xA0:  // [0] mechTypes - not needed (only the token is extracted)
            break;

        case 0xA1:  // [1] reqFlags BIT STRING
            init->bit_mask |= reqFlagsBit;
            break;

        case 0xA2:  // [2] mechToken OCTET STRING
            init->bit_mask |= mechTokenBit;
            if (fldLen >= 2 && data[innerOff] == 0x04) {
                uint32_t osLen = 0, osHdr = 0;
                if (spn_der_read_len(data + innerOff + 1, fldLen - 1, &osLen, &osHdr)) {
                    init->mechToken.length = osLen;
                    init->mechToken.value = (uint8_t*)(data + innerOff + 1 + osHdr);
                }
            }
            break;

        case 0xA3:  // [3] mechListMIC OCTET STRING
            init->bit_mask |= mechListMICBit;
            if (fldLen >= 2 && data[innerOff] == 0x04) {
                uint32_t osLen = 0, osHdr = 0;
                if (spn_der_read_len(data + innerOff + 1, fldLen - 1, &osLen, &osHdr)) {
                    init->mechListMIC.length = osLen;
                    init->mechListMIC.value = (uint8_t*)(data + innerOff + 1 + osHdr);
                }
            }
            break;

        case 0xA4:  // [4] negHints (NegTokenInit2 only)
            if (negHintsBit) init->bit_mask |= negHintsBit;
            break;
        }

        off = innerOff + fldLen;
    }

    return TRUE;
}

static BOOL spn_parse_negtokeninit(const uint8_t* data, uint32_t len, NegTokenInit* init)
{
    return spn_parse_negtokeninit_impl(data, len, init,
        NegTokenInit_reqFlags_present, NegTokenInit_mechToken_present,
        NegTokenInit_mechListMIC_present, 0);
}

BOOL DgbSpnegoDecodeNegotiationToken(const uint8_t* data, uint32_t len, NegotiationToken** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    if (!data || len < 2) return FALSE;

    NegotiationToken* nt = (NegotiationToken*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(NegotiationToken));
    if (!nt) return FALSE;

    uint8_t tag = data[0];

    //read outer choice length
    uint32_t outerLen = 0, outerHdr = 0;
    if (!spn_der_read_len(data + 1, len - 1, &outerLen, &outerHdr)) {
        LocalFree(nt);
        return FALSE;
    }

    uint32_t innerOff = 1 + outerHdr;
    uint32_t innerLen = outerLen;
    if (innerOff + innerLen > len) {
        LocalFree(nt);
        return FALSE;
    }

    //choice outer tags:
    //   [0] NegTokenInit  => A0
    //   [1] NegTokenTarg  => A1
    //   [2] NegTokenInit2 => A2
    if (tag == 0xA0) {
        nt->choice = negTokenInit_chosen;
        spn_parse_negtokeninit(data + innerOff, innerLen, &nt->u.negTokenInit);
    }
    else if (tag == 0xA1) {
        nt->choice = negTokenTarg_chosen;
        spn_parse_negtokentarg(data + innerOff, innerLen, &nt->u.negTokenTarg);
    }
    else if (tag == 0xA2) {
        nt->choice = negTokenInit2_chosen;
        //same field layout as negtokeninit, but the init2 bit-mask constants
        //(shifted by the extra negHints field)
        spn_parse_negtokeninit_impl(data + innerOff, innerLen, (NegTokenInit*)&nt->u.negTokenInit2,
            NegTokenInit2_reqFlags_present, NegTokenInit2_mechToken_present,
            NegTokenInit2_mechListMIC_present, NegTokenInit2_negHints_present);
    }
    else {
        nt->choice = negTokenInit_chosen;  //tolerant fallback
    }

    *ppOut = nt;
    return TRUE;
}


//memory management


void DgbSpnegoFreeInitialNegToken(InitialNegToken* t)
{
    if (!t) return;
    LocalFree(t);
}

void DgbSpnegoFreeNegotiationToken(NegotiationToken* t)
{
    if (!t) return;
    LocalFree(t);
}


//generic api


BOOL DgbSpnegoEncodeData(void* pDataStruct, uint32_t dwPdu, DGB_BUFFER* out)
{
    if (!pDataStruct || !out) return FALSE;

    if (dwPdu == SPNEGO_PDU_NegotiationToken) {
        return DgbSpnegoEncodeNegotiationToken((NegotiationToken*)pDataStruct, out);
    }

    return FALSE;
}

BOOL DgbSpnegoDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut)
{
    if (!ppOut || !data || len == 0) return FALSE;
    *ppOut = NULL;

    if (dwPdu == SPNEGO_PDU_InitialNegToken) {
        return DgbSpnegoDecodeInitialNegToken(data, len, (InitialNegToken**)ppOut);
    }

    if (dwPdu == SPNEGO_PDU_NegotiationToken) {
        return DgbSpnegoDecodeNegotiationToken(data, len, (NegotiationToken**)ppOut);
    }

    return FALSE;
}

void DgbSpnegoFreeDecoded(void* pDataStruct, uint32_t dwPdu)
{
    if (!pDataStruct) return;

    if (dwPdu == SPNEGO_PDU_InitialNegToken) {
        DgbSpnegoFreeInitialNegToken((InitialNegToken*)pDataStruct);
    } else if (dwPdu == SPNEGO_PDU_NegotiationToken) {
        DgbSpnegoFreeNegotiationToken((NegotiationToken*)pDataStruct);
    } else {
        LocalFree(pDataStruct);
    }
}
