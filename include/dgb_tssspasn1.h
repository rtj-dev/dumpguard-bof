// dgb_tssspasn1.h - TSRequest/TSCredentials ASN.1 Encoding/Decoding
#ifndef DGB_TSSSPASN1_H
#define DGB_TSSSPASN1_H

#include "dgb_types.h"
#include "dgb_buffer.h"

//TSRequest encoding

//encode TSRequest to DER
BOOL DgbTsEncodeRequest(const TSRequest* req, DGB_BUFFER* out);

//encode TSRemoteGuardInnerPacket to DER
BOOL DgbTsEncodeRemoteGuardInnerPacket(const TSRemoteGuardInnerPacket* pkt, DGB_BUFFER* out);

//tsrequest decoding

//decode TSRequest from DER (allocates structure)
BOOL DgbTsDecodeRequest(const uint8_t* data, uint32_t len, TSRequest** ppOut);

//decode TSCredentials from DER
BOOL DgbTsDecodeCredentials(const uint8_t* data, uint32_t len, TSCredentials** ppOut);

//decode TSPasswordCreds from DER
BOOL DgbTsDecodePasswordCreds(const uint8_t* data, uint32_t len, TSPasswordCreds** ppOut);

//decode TSRemoteGuardCreds from DER
BOOL DgbTsDecodeRemoteGuardCreds(const uint8_t* data, uint32_t len, TSRemoteGuardCreds** ppOut);

//decode TSRemoteGuardInnerPacket from DER
BOOL DgbTsDecodeRemoteGuardInnerPacket(const uint8_t* data, uint32_t len, TSRemoteGuardInnerPacket** ppOut);

//free decoded TSRequest
void DgbTsFreeRequest(TSRequest* req);

//free decoded TSCredentials
void DgbTsFreeCredentials(TSCredentials* creds);

//free decoded TSPasswordCreds
void DgbTsFreePasswordCreds(TSPasswordCreds* pwd);

//free decoded TSRemoteGuardCreds
void DgbTsFreeRemoteGuardCreds(TSRemoteGuardCreds* rg);

//free decoded TSRemoteGuardInnerPacket
void DgbTsFreeRemoteGuardInnerPacket(TSRemoteGuardInnerPacket* pkt);

//encode any TS PDU
BOOL DgbTsEncodeData(void* pDataStruct, uint32_t dwPdu, DGB_BUFFER* out);

//decode any TS PDU
BOOL DgbTsDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut);

//free decoded TS PDU
void DgbTsFreeDecoded(void* pDataStruct, uint32_t dwPdu);

#endif //dG_TSSSPASN1_H
