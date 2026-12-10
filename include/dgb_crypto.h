//dgb_crypto.h - DumpGuard Crypto Layer for BOF
//kerberos encryption, checksums, and CredSSP wrap/unwrap
#ifndef DGB_CRYPTO_H
#define DGB_CRYPTO_H

#include "beacon.h"
#include "dgb_types.h"
#include "dgb_buffer.h"

//per-run reset of the credssp session state (key material must not persist
//between runs) - called from go_impl
void DgbCredsspResetState(void);


//kerberos Checksum (via cryptdll)

//compute Kerberos checksum over multiple buffers
BOOL DgbKrbChecksum(
    KERB_CTYPE ctype,
    KERB_KEY_USAGE keyUsage,
    const uint8_t* key, uint32_t keyLen,
    const uint8_t* const* bufs,
    const uint32_t* lens,
    uint32_t nbufs,
    DGB_BUFFER* outChecksum);

//AES HMAC-SHA1-96 signing (returns 20 bytes, first 12 are the checksum)
BOOL DgbKrbSign(
    int etype,
    const uint8_t* key, uint32_t keyLen,
    KERB_KEY_USAGE keyUsage,
    const uint8_t* data1, uint32_t len1,
    const uint8_t* data2, uint32_t len2,
    uint8_t out20[20]);


//SPNEGO MIC (RFC4121)

//build SPNEGO MechListMIC token (28 bytes: 16-byte header + 12-byte checksum)
BOOL DgbSpnegoMakeMic(
    int etype,
    const uint8_t* acceptorSubkey, uint32_t keyLen,
    uint64_t seqNoBE,
    const uint8_t* mechlistDer, uint32_t mechlistLen,
    DGB_BUFFER* micTokenOut);


//SHA-256 (via BCrypt)

//compute SHA-256 hash
BOOL DgbSha256(const uint8_t* data, uint32_t len, DGB_BUFFER* out32);


//CredSSP Binding Hash

//calculate binding hash: SHA256(label || client_nonce || cert_pubkey)
//isClient: TRUE for client-to-server, FALSE for server-to-client
BOOL DgbCredsspBindingHash(
    const uint8_t* clientNonce, uint32_t nonceLen,
    const uint8_t* certPubkey, uint32_t pubkeyLen,
    BOOL isClient,
    DGB_BUFFER* outHash);


//CredSSP Context Management

//set the CredSSP encryption context (etype and key)
BOOL DgbCredsspSetContext(int etype, const uint8_t* key, uint32_t keyLen);

//initialize sequence number
void DgbCredsspInitSeq(uint64_t seq);

//get current sequence number
uint64_t DgbCredsspGetSeq(void);


//credSSP Wrap/Unwrap (GSS-API style)

//generic wrap: encrypt plaintext to GSS wrap token
BOOL DgbCredsspWrap(const DGB_BUFFER* plain, DGB_BUFFER* tokenOut);

//generic unwrap: decrypt GSS wrap token to plaintext
BOOL DgbCredsspUnwrap(const DGB_BUFFER* token, DGB_BUFFER* plainOut);


//CredSSP PubKeyAuth Handling

//decrypt PubKeyAuth from client (returns 32-byte binding hash)
BOOL DgbCredsspDecryptPubKeyAuth(
    int etype,
    const uint8_t* key, uint32_t keyLen,
    const uint8_t* cipher, uint32_t cipherLen,
    DGB_BUFFER* plainOut);

//encrypt PubKeyAuth reply (server to client)
BOOL DgbCredsspEncryptPubKeyAuthReply(
    int etype,
    const uint8_t* key, uint32_t keyLen,
    const uint8_t* serverBindingHash,  // 32 bytes
    DGB_BUFFER* cipherOut);


//credssp AuthInfo Handling

//decrypt AuthInfo (TSCredentials DER)
BOOL DgbCredsspDecryptAuthInfo(
    int etype,
    const uint8_t* key, uint32_t keyLen,
    const uint8_t* cipher, uint32_t cipherLen,
    DGB_BUFFER* plainOut);


//transform seal buffer (encrypt or decrypt)
BOOL DgbCredsspTransformSealBuffer(
    int plainEtype,
    const uint8_t* key, uint32_t keyLen,
    KERB_KEY_USAGE keyUsage,
    const uint8_t* confIn, uint32_t confLen,
    const uint8_t* dataIn, uint32_t dataLen,
    const uint8_t* hdrIn, uint32_t hdrLen,
    BOOL encrypt,
    DGB_BUFFER* confOut,
    DGB_BUFFER* dataOut,
    DGB_BUFFER* hdrOut);


//RC4-HMAC (RFC 4757, etype 23) - native implementation via BCrypt.
//the cryptdll RC4 engine's decrypt fails on RC4-deprecated builds
//(Server 2025 era: fnDecrypt returns 0xC0000001 after writing output -
//checksum-verify internally stubbed), so etype 23 never touches cryptdll
BOOL DgbRc4HmacEncrypt(
    KERB_KEY_USAGE keyUsage,
    const DGB_BUFFER* key,
    const DGB_BUFFER* plain,
    DGB_BUFFER* cipher);

BOOL DgbRc4HmacDecrypt(
    KERB_KEY_USAGE keyUsage,
    const DGB_BUFFER* key,
    const DGB_BUFFER* cipher,
    DGB_BUFFER* plain);

#endif //dG_CRYPTO_H
