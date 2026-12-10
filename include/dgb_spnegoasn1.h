// dgb_spnegoasn1.h - SPNEGO Token Encoding/Decoding
#ifndef DGB_SPNEGOASN1_H
#define DGB_SPNEGOASN1_H

#include "dgb_types.h"
#include "dgb_buffer.h"

//SPNEGO Token Encoding

//encode NegTokenInit to DER
BOOL DgbSpnegoEncodeNegTokenInit(const NegTokenInit* nt, DGB_BUFFER* out);

//encode NegTokenInit2 to DER
BOOL DgbSpnegoEncodeNegTokenInit2(const NegTokenInit2* nt, DGB_BUFFER* out);

//encode NegTokenTarg to DER
BOOL DgbSpnegoEncodeNegTokenTarg(const NegTokenTarg* nt, DGB_BUFFER* out);

//encode NegotiationToken (wrapper with CHOICE tag)
BOOL DgbSpnegoEncodeNegotiationToken(const NegotiationToken* tok, DGB_BUFFER* out);

//SPNEGO Token Decoding

//decode InitialNegToken from DER
BOOL DgbSpnegoDecodeInitialNegToken(const uint8_t* data, uint32_t len, InitialNegToken** ppOut);

//decode NegotiationToken from DER
BOOL DgbSpnegoDecodeNegotiationToken(const uint8_t* data, uint32_t len, NegotiationToken** ppOut);

//memory Management

//free decoded SPNEGO structures
void DgbSpnegoFreeInitialNegToken(InitialNegToken* t);
void DgbSpnegoFreeNegotiationToken(NegotiationToken* t);

//generic API (matches original SpnegoEncodeData/SpnegoDecodeData)


BOOL DgbSpnegoEncodeData(void* pDataStruct, uint32_t dwPdu, DGB_BUFFER* out);
BOOL DgbSpnegoDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut);
void DgbSpnegoFreeDecoded(void* pDataStruct, uint32_t dwPdu);

#endif //dG_SPNEGOASN1_H
